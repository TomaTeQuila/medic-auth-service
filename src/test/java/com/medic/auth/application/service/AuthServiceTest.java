package com.medic.auth.application.service;

import com.medic.auth.domain.exception.*;
import com.medic.auth.domain.model.*;
import com.medic.auth.infrastructure.messaging.OutboxUserEventPublisher;
import com.medic.auth.infrastructure.persistence.*;
import com.medic.auth.infrastructure.security.JwtTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private JpaUserRepository userRepository;
    @Mock
    private JpaRoleRepository roleRepository;
    @Mock
    private JpaEmailVerificationTokenRepository verificationTokenRepository;
    @Mock
    private JpaRefreshTokenRepository refreshTokenRepository;
    @Mock
    private OutboxUserEventPublisher eventPublisher;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private JwtTokenProvider tokenProvider;
    @Mock
    private AuthenticationManager authenticationManager;

    private AuthService authService;

    @BeforeEach
    void setUp() {
        authService = new AuthService(
                userRepository, roleRepository, verificationTokenRepository,
                refreshTokenRepository, eventPublisher, passwordEncoder,
                tokenProvider, authenticationManager, false
        );
    }

    @Test
    void register_ShouldCreateUserAndPublishEvent_WhenEmailDoesNotExist() {
        // Given
        String email = "test@test.com";
        String password = "password123";
        String fullName = "Test User";
        String phone = "+56912345678";

        Role patientRole = new Role(UserRole.PACIENTE);
        patientRole.setId(1L);

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(roleRepository.findByName(UserRole.PACIENTE)).thenReturn(Optional.of(patientRole));
        when(passwordEncoder.encode(password)).thenReturn("hashedPassword");

        User savedUser = new User();
        savedUser.setId(1L);
        savedUser.setEmail(email);
        when(userRepository.save(any(User.class))).thenReturn(savedUser);

        when(verificationTokenRepository.save(any(EmailVerificationToken.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        // When
        boolean debugAutoVerify = authService.register(email, password, fullName, phone, false);

        // Then
        assertFalse(debugAutoVerify);
        verify(userRepository).existsByEmail(email);
        verify(userRepository).save(any(User.class));
        verify(verificationTokenRepository).save(any(EmailVerificationToken.class));
        verify(eventPublisher).publishUserRegistered(any(User.class), anyString());
    }

    @Test
    void register_ShouldAutoVerifyAndSkipNotifier_WhenDebugAutoVerifyIsEnabledAndRequested() {
        // Given
        authService = new AuthService(
                userRepository, roleRepository, verificationTokenRepository,
                refreshTokenRepository, eventPublisher, passwordEncoder,
                tokenProvider, authenticationManager, true
        );

        String email = "debug@test.com";
        Role patientRole = new Role(UserRole.PACIENTE);
        patientRole.setId(1L);

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(roleRepository.findByName(UserRole.PACIENTE)).thenReturn(Optional.of(patientRole));
        when(passwordEncoder.encode("password123")).thenReturn("hashedPassword");
        when(userRepository.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));

        // When
        boolean debugAutoVerify = authService.register(email, "password123", "Debug User", "+56912345678", true);

        // Then
        assertTrue(debugAutoVerify);
        verify(userRepository).save(argThat(user ->
                Boolean.TRUE.equals(user.getActive())
                        && Boolean.TRUE.equals(user.getEmailVerified())
        ));
        verify(verificationTokenRepository, never()).save(any());
        verify(eventPublisher, never()).publishUserRegistered(any(), any());
    }

    @Test
    void register_ShouldUseNotifierFlow_WhenDebugAutoVerifyIsEnabledButNotRequested() {
        // Given
        authService = new AuthService(
                userRepository, roleRepository, verificationTokenRepository,
                refreshTokenRepository, eventPublisher, passwordEncoder,
                tokenProvider, authenticationManager, true
        );

        String email = "debug-off@test.com";
        Role patientRole = new Role(UserRole.PACIENTE);
        patientRole.setId(1L);

        User savedUser = new User();
        savedUser.setId(1L);
        savedUser.setEmail(email);

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(roleRepository.findByName(UserRole.PACIENTE)).thenReturn(Optional.of(patientRole));
        when(passwordEncoder.encode("password123")).thenReturn("hashedPassword");
        when(userRepository.save(any(User.class))).thenReturn(savedUser);

        // When
        boolean debugAutoVerify = authService.register(email, "password123", "Debug User", "+56912345678", false);

        // Then
        assertFalse(debugAutoVerify);
        verify(verificationTokenRepository).save(any(EmailVerificationToken.class));
        verify(eventPublisher).publishUserRegistered(any(), anyString());
    }

    @Test
    void register_ShouldThrowException_WhenEmailAlreadyExists() {
        // Given
        String email = "existing@test.com";
        when(userRepository.existsByEmail(email)).thenReturn(true);

        // When & Then
        assertThrows(UserAlreadyExistsException.class, () ->
                authService.register(email, "password", "Test", "+56912345678", false)
        );

        verify(userRepository, never()).save(any());
        verify(eventPublisher, never()).publishUserRegistered(any(), any());
    }

    @Test
    void login_ShouldThrowException_WhenCredentialsAreInvalid() {
        // Given
        String email = "test@test.com";
        String password = "wrongpassword";

        when(authenticationManager.authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenThrow(new BadCredentialsException("Invalid credentials"));

        // When & Then
        assertThrows(InvalidCredentialsException.class, () ->
                authService.login(email, password)
        );

        verify(userRepository, never()).findByEmail(any());
        verify(tokenProvider, never()).generateAccessToken(any());
    }

    @Test
    void verifyEmail_ShouldThrowException_WhenTokenIsExpired() {
        // Given
        String tokenString = "expired-token";
        EmailVerificationToken token = new EmailVerificationToken();
        token.setToken(tokenString);
        token.setUserId(1L);
        token.setExpiresAt(LocalDateTime.now().minusHours(1)); // Expired

        when(verificationTokenRepository.findByToken(tokenString))
                .thenReturn(Optional.of(token));

        // When & Then
        assertThrows(TokenExpiredException.class, () ->
                authService.verifyEmail(tokenString)
        );

        verify(userRepository, never()).save(any());
        verify(eventPublisher, never()).publishEmailVerified(any());
    }
}
