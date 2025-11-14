package com.amjad.security.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.stereotype.Service;

@Service
public class JWTService {
    private static final String SECRET_KEY = "68B9572DE94173536344EBDB72AAF"; //usually this to be stored in .env
    public String extractUsername(String token){
        return null;
    }

    private Claims extractAllClaims(String token){
        return Jwts.parser() // creates a jwts parser builder instance
                .verifyWith(getSigningKey())  // check if the jwt has been tampered are not by verifying it with the secret key
                .build() // creates the jwt parser object after verifying with the key, setting it up to parse next tokens
                .parseSignedClaims(token)      // parses the JWT String into header, payload , signature
                .getPayload();                  // Changed from getBody()

    }
}
