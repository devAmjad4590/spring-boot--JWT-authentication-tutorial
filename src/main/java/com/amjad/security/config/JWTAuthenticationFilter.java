package com.amjad.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JWTAuthenticationFilter extends OncePerRequestFilter {

    private final JWTService jwtService;

    @Override
    protected void doFilterInternal(
           @NonNull HttpServletRequest request,
           @NonNull HttpServletResponse response,
           @NonNull  FilterChain filterChain) throws ServletException, IOException {
        final String authHeader =  request.getHeader("Authorization"); //contains the JWT token
        final String jwt;
        final String userEmail;
        if(authHeader == null  || !authHeader.startsWith("Bearer ")){
            filterChain.doFilter(request, response); // pass to the next filter
            return;
        }
        // extracting the token from the header
        jwt = authHeader.substring(7);
        userEmail =  jwtService.extractUsername(jwt); // todo extract the user email from JWT Token
    }
}
