package com.anonymouschat.backend.controller;

import com.anonymouschat.backend.dto.request.message.SendMessageRequestDto;
import com.anonymouschat.backend.dto.request.message.SubscribeAddressesRequestDto;
import com.anonymouschat.backend.messaging.AddressSubscriptionRegistry;
import com.anonymouschat.backend.service.RateLimitService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.messaging.handler.annotation.MessageMapping;
import org.springframework.messaging.handler.annotation.Payload;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Controller;

import java.security.Principal;
import java.time.Duration;

@Controller
@RequiredArgsConstructor
public class ChatWebSocketController {

    private final SimpMessagingTemplate messagingTemplate;
    private final AddressSubscriptionRegistry addressRegistry;
    private final StringRedisTemplate redisTemplate;
    private final RateLimitService rateLimitService;

    private static final Duration OFFLINE_QUEUE_TTL = Duration.ofDays(1);

    // Tope de cola en Redis para mensajes offline -- si ya hay 60
    // mensajes sin leer acumulados en esta dirección, se ignora
    // cualquier mensaje adicional hasta que el destinatario se
    // conecte y los drene. Protege contra que alguien te llene la
    // bandeja mientras estás desconectado. Es un control DISTINTO al
    // rate-limit por minuto de RateLimitService (ese frena velocidad;
    // este frena acumulado total sin leer).
    private static final long MAX_QUEUED_PER_ADDRESS = 100;

    @MessageMapping("/chat.send")
    public void processMessage(@Payload SendMessageRequestDto request, Principal principal) {
        String address = request.recipientAddress();
        if (address == null || address.isBlank()) {
            return;
        }

        // RATE LIMIT POR DIRECCIÓN DE DESTINO -- por minuto.
        if (!rateLimitService.registerAddressMessageAttempt(address)) {
            return;
        }

        if (addressRegistry.isAddressActive(address)) {
            messagingTemplate.convertAndSend(
                    AddressSubscriptionRegistry.topicFor(address),
                    request.encryptedEnvelope()
            );
        } else {
            String redisKey = "queue:" + address;
            Long currentSize = redisTemplate.opsForList().size(redisKey);
            if (currentSize != null && currentSize >= MAX_QUEUED_PER_ADDRESS) {
                return;
            }
            redisTemplate.opsForList().rightPush(redisKey, request.encryptedEnvelope());
            redisTemplate.expire(redisKey, OFFLINE_QUEUE_TTL);
        }
    }

    @MessageMapping("/subscribe.addresses")
    public void subscribeAddresses(@Payload SubscribeAddressesRequestDto request, Principal principal) {
        // no-op, ver nota original
    }
}