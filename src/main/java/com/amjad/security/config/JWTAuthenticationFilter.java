package com.amjad.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JWTAuthenticationFilter extends OncePerRequestFilter {

    private final JWTService jwtService;
    private final UserDetailsService userDetailsService;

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
        if(userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null){
            // why do we need to know that the token is valid but the user isn ot authenticed? what does that mean?t
            // answer: requests are independents, and jwt is generated to know who is making the requests but not necessarily
            // who the user is. so spring system doesnt know who is the user is. therefore, we find that user as shown below.
            UserDetails userDetails  = this.userDetailsService.loadUserByUsername(userEmail);
            if(jwtService.isTokenValid(jwt, userDetails)) {
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities()
                );
                authToken.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }
        filterChain.doFilter(request, response);
    }
}
