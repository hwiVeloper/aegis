package com.example.detection.identity;

import jakarta.servlet.http.HttpServletRequest;

public interface ClientIdentityResolver {
    ClientIdentity resolve(HttpServletRequest req);
}
