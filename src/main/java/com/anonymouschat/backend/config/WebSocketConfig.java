package com.anonymouschat.backend.config;

import com.anonymouschat.backend.service.BlindSignatureService;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.messaging.simp.config.MessageBrokerRegistry;
import org.springframework.web.socket.config.annotation.EnableWebSocketMessageBroker;
import org.springframework.web.socket.config.annotation.StompEndpointRegistry;
import org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurer;
import org.springframework.web.socket.server.HandshakeInterceptor;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.socket.WebSocketHandler;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;

@Configuration
@EnableWebSocketMessageBroker
@RequiredArgsConstructor
public class WebSocketConfig implements WebSocketMessageBrokerConfigurer {

    private final BlindSignatureService blindSignatureService;

    @Override
    public void registerStompEndpoints(StompEndpointRegistry registry) {
        registry.addEndpoint("/ws")
                .addInterceptors(new AnonTokenHandshakeInterceptor(blindSignatureService))
                .setHandshakeHandler(new WebSocketHandshakeHandler())
                .setAllowedOriginPatterns("*");
    }

    @Override
    public void configureMessageBroker(MessageBrokerRegistry registry) {
        registry.enableSimpleBroker("/topic", "/queue");
        registry.setApplicationDestinationPrefixes("/app");
        registry.setUserDestinationPrefix("/user");
    }

    private static class AnonTokenHandshakeInterceptor implements HandshakeInterceptor {

        // Logger propio de esta clase estática anidada -- NO se puede
        // usar un @Slf4j de la clase externa (WebSocketConfig) porque
        // Lombok genera ese campo "log" a nivel de la clase que lleva
        // la anotación, y esta es una clase distinta (aunque anidada).
        private static final Logger log = LoggerFactory.getLogger(AnonTokenHandshakeInterceptor.class);

        private final BlindSignatureService blindSignatureService;

        AnonTokenHandshakeInterceptor(BlindSignatureService blindSignatureService) {
            this.blindSignatureService = blindSignatureService;
        }

        @Override
        public boolean beforeHandshake(
                ServerHttpRequest request,
                ServerHttpResponse response,
                WebSocketHandler wsHandler,
                Map<String, Object> attributes) {

            if (!(request instanceof ServletServerHttpRequest servletRequest)) {
                log.warn("Handshake rechazado: request no es ServletServerHttpRequest");
                return false;
            }

            String anonTokenB64 = servletRequest.getServletRequest().getParameter("anonToken");
            String sigB64 = servletRequest.getServletRequest().getParameter("sig");
            String epochStr = servletRequest.getServletRequest().getParameter("epoch");

            if (anonTokenB64 == null || anonTokenB64.isBlank()
                    || sigB64 == null || sigB64.isBlank()
                    || epochStr == null || epochStr.isBlank()) {
                log.warn("Handshake rechazado: faltan parámetros (anonToken={}, sig={}, epoch={})",
                        anonTokenB64 != null, sigB64 != null, epochStr);
                return false;
            }

            try {
                long keyEpoch = Long.parseLong(epochStr);

                if (!blindSignatureService.isEpochValid(keyEpoch)) {
                    log.warn("Handshake rechazado: epoch inválido/vencido. recibido={}, actual={}",
                            keyEpoch, blindSignatureService.currentEpoch());
                    return false;
                }

                byte[] token = Base64.getDecoder().decode(anonTokenB64);
                BigInteger signature = new BigInteger(1, Base64.getDecoder().decode(sigB64));

                if (!blindSignatureService.verify(token, signature, keyEpoch)) {
                    log.warn("Handshake rechazado: firma inválida para epoch={}", keyEpoch);
                    return false;
                }

                if (!blindSignatureService.markTokenAsUsedOnce(token)) {
                    log.warn("Handshake rechazado: token ya usado (replay) para epoch={}", keyEpoch);
                    return false;
                }

                log.info("Handshake anónimo aceptado, epoch={}", keyEpoch);
                attributes.put("connectionId", sha256Hex(token));
                return true;
            } catch (Exception e) {
                log.error("Handshake rechazado: excepción inesperada", e);
                return false;
            }
        }

        @Override
        public void afterHandshake(
                ServerHttpRequest request,
                ServerHttpResponse response,
                WebSocketHandler wsHandler,
                Exception exception) {
            // no-op
        }

        private static String sha256Hex(byte[] input) {
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] hash = digest.digest(input);
                StringBuilder sb = new StringBuilder();
                for (byte b : hash) sb.append(String.format("%02x", b));
                return sb.toString();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }
}