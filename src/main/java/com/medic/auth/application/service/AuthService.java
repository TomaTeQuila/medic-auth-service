package com.medic.auth.application.service;

import com.medic.auth.domain.exception.*;
import com.medic.auth.domain.model.*;
import com.medic.auth.infrastructure.messaging.OutboxUserEventPublisher;
import com.medic.auth.infrastructure.persistence.*;
import com.medic.auth.infrastructure.rest.dto.LoginResponse;
import com.medic.auth.infrastructure.security.JwtTokenProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.UUID;

@Service
public class AuthService {

    private static final Logger logger = LoggerFactory.getLogger(AuthService.class);

    private final JpaUserRepository userRepository;
    private final JpaRoleRepository roleRepository;
    private final JpaEmailVerificationTokenRepository verificationTokenRepository;
    private final JpaRefreshTokenRepository refreshTokenRepository;
    private final OutboxUserEventPublisher eventPublisher;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider tokenProvider;
    private final AuthenticationManager authenticationManager;
    private final boolean debugAutoVerify;

    public AuthService(JpaUserRepository userRepository,
                       JpaRoleRepository roleRepository,
                       JpaEmailVerificationTokenRepository verificationTokenRepository,
                       JpaRefreshTokenRepository refreshTokenRepository,
                       OutboxUserEventPublisher eventPublisher,
                       PasswordEncoder passwordEncoder,
                       JwtTokenProvider tokenProvider,
                       AuthenticationManager authenticationManager,
                       @Value("${medic.auth.debug-auto-verify:false}") boolean debugAutoVerify) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.verificationTokenRepository = verificationTokenRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.eventPublisher = eventPublisher;
        this.passwordEncoder = passwordEncoder;
        this.tokenProvider = tokenProvider;
        this.authenticationManager = authenticationManager;
        this.debugAutoVerify = debugAutoVerify;
    }

    @Transactional
    public boolean register(String email, String password, String fullName, String phone, boolean debugAutoVerifyRequested) {
        logger.info("Registering new user with email: {}", email);

        if (userRepository.existsByEmail(email)) {
            throw new UserAlreadyExistsException(email);
        }

        boolean effectiveDebugAutoVerify = debugAutoVerify && debugAutoVerifyRequested;

        Role patientRole = roleRepository.findByName(UserRole.PACIENTE)
                .orElseThrow(() -> new IllegalStateException("PACIENTE role not found"));

        User user = new User();
        user.setEmail(email);
        user.setPasswordHash(passwordEncoder.encode(password));
        user.setFullName(fullName);
        user.setPhone(phone);
        user.setRole(patientRole);
        user.setActive(effectiveDebugAutoVerify);
        user.setEmailVerified(effectiveDebugAutoVerify);

        User savedUser = userRepository.save(user);
        logger.info("User created with id: {}", savedUser.getId());

        if (effectiveDebugAutoVerify) {
            logger.warn("Debug auto-verify was requested and enabled. User {} was registered as active and email-verified without notifier flow.", savedUser.getEmail());
            return true;
        }

        // Generate verification token
        EmailVerificationToken token = new EmailVerificationToken();
        token.setUserId(savedUser.getId());
        token.setToken(UUID.randomUUID().toString());
        token.setExpiresAt(LocalDateTime.now().plusHours(24));
        verificationTokenRepository.save(token);

        // Publish event via Outbox
        eventPublisher.publishUserRegistered(savedUser, token.getToken());
        logger.info("User registration event published for user: {}", savedUser.getEmail());
        return false;
    }

    @Transactional
    public void verifyEmail(String tokenString) {
        logger.info("Verifying email with token");

        EmailVerificationToken token = verificationTokenRepository.findByToken(tokenString)
                .orElseThrow(() -> new InvalidTokenException("Invalid verification token"));

        if (token.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new TokenExpiredException("Verification token expired");
        }

        User user = userRepository.findById(token.getUserId())
                .orElseThrow(() -> new UserNotFoundException(token.getUserId()));

        user.setEmailVerified(true);
        user.setActive(true);
        userRepository.save(user);

        verificationTokenRepository.deleteByUserId(user.getId());

        eventPublisher.publishEmailVerified(user);
        logger.info("Email verified for user: {}", user.getEmail());
    }

    @Transactional
    public LoginResponse login(String email, String password) {
        logger.info("Login attempt for email: {}", email);

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(email, password)
            );
        } catch (AuthenticationException e) {
            logger.error("Authentication failed for email: {}", email);
            throw new InvalidCredentialsException();
        }

        User user = userRepository.findByEmail(email)
                .orElseThrow(InvalidCredentialsException::new);

        if (!user.getEmailVerified()) {
            throw new EmailNotVerifiedException("Email not verified. Please check your inbox.");
        }

        String accessToken = tokenProvider.generateAccessToken(user);

        String refreshTokenString = UUID.randomUUID().toString();
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUserId(user.getId());
        refreshToken.setToken(refreshTokenString);
        refreshToken.setExpiresAt(LocalDateTime.now().plusDays(7));
        refreshToken.setRevoked(false);
        refreshTokenRepository.save(refreshToken);

        logger.info("Login successful for user: {}", user.getEmail());
        return new LoginResponse(accessToken, refreshTokenString, user.getId(), user.getEmail());
    }

    @Transactional
    public LoginResponse refreshToken(String refreshTokenString) {
        logger.info("Refreshing token");

        RefreshToken refreshToken = refreshTokenRepository.findByToken(refreshTokenString)
                .orElseThrow(() -> new InvalidTokenException("Invalid refresh token"));

        if (refreshToken.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new TokenExpiredException("Refresh token expired");
        }

        if (refreshToken.getRevoked()) {
            throw new InvalidTokenException("Refresh token revoked");
        }

        User user = userRepository.findById(refreshToken.getUserId())
                .orElseThrow(() -> new UserNotFoundException(refreshToken.getUserId()));

        String newAccessToken = tokenProvider.generateAccessToken(user);

        return new LoginResponse(newAccessToken, refreshTokenString, user.getId(), user.getEmail());
    }

    @Transactional
    public void logout(String refreshTokenString) {
        logger.info("Logging out user");

        RefreshToken refreshToken = refreshTokenRepository.findByToken(refreshTokenString)
                .orElseThrow(() -> new InvalidTokenException("Invalid refresh token"));

        refreshToken.setRevoked(true);
        refreshTokenRepository.save(refreshToken);

        logger.info("Refresh token revoked");
    }

    public User getUserById(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new UserNotFoundException(userId));
    }

    public User getUserByEmail(String email) {
        return userRepository.findByEmail(email)
                .orElseThrow(() -> new UserNotFoundException(email));
    }
}
