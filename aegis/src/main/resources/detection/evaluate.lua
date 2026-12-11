-- Atomic detection evaluation (one Redis node, no KEYS: keys are built from input; single instance, not cluster).
-- Compatible with Redis 5.0 Lua (EVAL, cjson, PFADD/PFCOUNT, SET NX PX, INCR/INCRBY, HGET/HSET,
-- LPUSH/LTRIM/LRANGE, PEXPIRE/EXPIRE/PTTL). Time comes from ARGV, never from TIME.
--
-- ARGV[1] (JSON):
--   {"now":ms,"prefix":"aegis:","esc":{throttleAt,tempBlockAt,violationWindowSeconds,tempBlockSeconds,
--     longBlockAfterTemps,tempCountWindowSeconds,longBlockSeconds},
--    "subjects":[{"key","cap":level,"checks":[{rule,type,enforce,threshold,window,value,seq,samples,cv,maxMean}]}]}
-- Returns (JSON):
--   {"subjects":[{"key","blocked":level,"blockTtl":ms,"prev":level,"stage":level,"shadow":level,"created":level,
--     "violations":[{rule,enforce,first,observed,threshold}]}]}
--   "created" is the block level this call SET on this node (TEMP_BLOCK/LONG_BLOCK), 0 otherwise: a block that was
--   merely found ("blocked") is never reported as created, so the caller records only blocks it started (R36).

-- Effects replication (no-op on Redis 7): replicas receive the resulting writes, and writes after time-dependent
-- reads such as PTTL stay legal on Redis versions that flag them non-deterministic.
redis.replicate_commands()

local input = cjson.decode(ARGV[1])
local now = tonumber(input.now)
local P = input.prefix
local esc = input.esc

local TEMP_BLOCK = 3
local LONG_BLOCK = 4
local INTERVAL_LIST_TTL_MS = 600000

-- cjson decodes JSON null as a truthy sentinel; normalise it to nil
local function opt(v)
  if v == nil or v == cjson.null then return nil end
  return v
end

-- integer-valued number as a plain decimal string (avoids %d overflow on 32-bit long platforms)
local function int(n)
  return string.format('%.0f', n)
end

local function stageOf(n)
  if n <= 0 then return 0 end
  if n < esc.throttleAt then return 1 end
  if n < esc.tempBlockAt then return 2 end
  return 3
end

local function windowSeconds(c)
  local w = tonumber(opt(c.window)) or 0
  if w < 1 then w = 1 end
  return w
end

local function bucket(w)
  return int(math.floor(now / 1000 / w))
end

-- SET key 1 NX PX ms; true when this call created the marker
local function markFirst(k, ms)
  return redis.call('SET', k, '1', 'NX', 'PX', int(ms)) ~= false
end

local function violation(c, first, observed, threshold)
  return { rule = c.rule, enforce = c.enforce == true, first = first, observed = observed, threshold = threshold }
end

local function checkRate(key, c, out)
  local w = windowSeconds(c)
  local k = P .. 'r:' .. c.rule .. ':' .. key .. ':' .. bucket(w)
  local n = redis.call('INCR', k)
  if n == 1 then redis.call('PEXPIRE', k, int(w * 1000 + 1000)) end
  local threshold = tonumber(c.threshold)
  if n > threshold then
    out[#out + 1] = violation(c, n == threshold + 1, n, threshold)
  end
end

local function checkEnumDistinct(key, c, value, w, out)
  local base = 'e:' .. c.rule .. ':' .. key .. ':' .. bucket(w)
  local h = P .. base
  redis.call('PFADD', h, value)
  if redis.call('PTTL', h) < 0 then redis.call('PEXPIRE', h, int(w * 1000 + 1000)) end
  local d = redis.call('PFCOUNT', h)
  local threshold = tonumber(c.threshold)
  if d > threshold then
    out[#out + 1] = violation(c, markFirst(P .. 'ef:' .. base, w * 1000), d, threshold)
  end
end

local function checkEnumStreak(key, c, value, w, out)
  local seq = tonumber(opt(c.seq))
  local id = tonumber(value)
  if seq == nil or id == nil or id ~= math.floor(id) then return end
  local s = P .. 'es:' .. key
  local last = tonumber(redis.call('HGET', s, 'last'))
  local streak = 1
  if last ~= nil and math.abs(id - last) == 1 then
    streak = (tonumber(redis.call('HGET', s, 'streak')) or 1) + 1
  end
  redis.call('HSET', s, 'last', value, 'streak', streak)
  redis.call('PEXPIRE', s, int(w * 1000))
  if streak >= seq then
    out[#out + 1] = violation(c, streak == seq, streak, seq)
  end
end

local function checkEnum(key, c, out)
  local value = opt(c.value)
  if value == nil then return end
  value = tostring(value)
  local w = windowSeconds(c)
  checkEnumDistinct(key, c, value, w, out)
  checkEnumStreak(key, c, value, w, out)
end

local function checkInterval(key, c, out)
  local samples = tonumber(opt(c.samples))
  local cvThreshold = tonumber(opt(c.cv))
  local maxMean = tonumber(opt(c.maxMean))
  if samples == nil or samples < 1 or cvThreshold == nil or maxMean == nil then return end
  local l = P .. 'iv:' .. key
  redis.call('LPUSH', l, int(now))
  redis.call('LTRIM', l, 0, samples)
  redis.call('PEXPIRE', l, INTERVAL_LIST_TTL_MS)
  local times = redis.call('LRANGE', l, 0, -1)
  if #times < samples + 1 then return end
  local gaps, sum = {}, 0
  for i = 1, samples do
    local g = tonumber(times[i]) - tonumber(times[i + 1])
    gaps[i] = g
    sum = sum + g
  end
  local mean = sum / samples
  local var = 0
  for i = 1, samples do
    var = var + (gaps[i] - mean) ^ 2
  end
  local cv = 0
  if mean ~= 0 then cv = math.sqrt(var / samples) / mean end
  if mean < maxMean and cv < cvThreshold then
    local w = windowSeconds(c)
    out[#out + 1] = violation(c, markFirst(P .. 'ivf:' .. key, w * 1000), cv, cvThreshold)
  end
end

local function checkFlag(key, c, out)
  local w = windowSeconds(c)
  out[#out + 1] = violation(c, markFirst(P .. 'f:' .. c.rule .. ':' .. key, w * 1000), 1, 0)
end

local CHECKS = { RATE = checkRate, ENUM = checkEnum, INTERVAL = checkInterval, FLAG = checkFlag }

-- INCRBY with a TTL set when the key is created by this call; returns the new value
local function addCount(k, by, ttlSeconds)
  local v = redis.call('INCRBY', k, by)
  if v == by then redis.call('EXPIRE', k, int(ttlSeconds)) end
  return v
end

local function readCount(k)
  return tonumber(redis.call('GET', k)) or 0
end

local function blockedResult(key, blk)
  local blkKey = P .. 'blk:' .. key
  local ttl = redis.call('PTTL', blkKey)
  local bh = P .. 'bh:' .. key
  redis.call('INCR', bh)
  if ttl > 0 then
    redis.call('PEXPIRE', bh, ttl)
  else
    -- block without expiry (should not happen): still keep the hit counter bounded
    ttl = 0
    redis.call('PEXPIRE', bh, int(esc.longBlockSeconds * 1000))
  end
  local level = tonumber(blk)
  return { key = key, blocked = level, blockTtl = ttl, prev = level, stage = level, shadow = 0, created = 0,
    violations = {} }
end

local function evaluate(subject)
  local key = subject.key
  local cap = tonumber(subject.cap)

  local blk = redis.call('GET', P .. 'blk:' .. key)
  if blk then return blockedResult(key, blk) end

  local vcKey = P .. 'vc:' .. key
  local mvcKey = P .. 'mvc:' .. key
  local vc = readCount(vcKey)
  local prev = math.min(stageOf(vc), cap)

  local violations = {}
  local checks = opt(subject.checks) or {}
  for _, c in ipairs(checks) do
    local fn = CHECKS[c.type]
    if fn then fn(key, c, violations) end
  end

  local n, m = 0, 0
  for _, v in ipairs(violations) do
    if v.first then
      if v.enforce then n = n + 1 else m = m + 1 end
    end
  end
  if n > 0 then vc = addCount(vcKey, n, esc.violationWindowSeconds) end
  local mvc
  if m > 0 then mvc = addCount(mvcKey, m, esc.violationWindowSeconds) else mvc = readCount(mvcKey) end

  local stage = math.min(stageOf(vc), cap)
  local shadow = math.min(stageOf(mvc), cap)

  local created = 0
  if n > 0 and stage == TEMP_BLOCK then
    local blkKey = P .. 'blk:' .. key
    redis.call('SET', blkKey, TEMP_BLOCK, 'PX', int(esc.tempBlockSeconds * 1000))
    created = TEMP_BLOCK
    local tc = addCount(P .. 'tc:' .. key, 1, esc.tempCountWindowSeconds)
    if tc >= esc.longBlockAfterTemps and cap >= LONG_BLOCK then
      redis.call('SET', blkKey, LONG_BLOCK, 'PX', int(esc.longBlockSeconds * 1000))
      stage = LONG_BLOCK
      created = LONG_BLOCK
    end
  end

  return { key = key, blocked = 0, blockTtl = 0, prev = prev, stage = stage, shadow = shadow, created = created,
    violations = violations }
end

local results = {}
for _, subject in ipairs(opt(input.subjects) or {}) do
  results[#results + 1] = evaluate(subject)
end
return cjson.encode({ subjects = results })
