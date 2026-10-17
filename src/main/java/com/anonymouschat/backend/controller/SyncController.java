package com.anonymouschat.backend.controller;

import com.anonymouschat.backend.dto.request.message.SubscribeAddressesRequestDto;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;

/**
 * The ONLY HTTP endpoint left in the whole messaging flow. Called
 * exactly once, right when the app unlocks (seed phrase / biometric
 * success) and is about to open the WebSocket -- drains whatever
 * accumulated in Redis for the caller's own addresses while they
 * were disconnected, then the app switches over entirely to the
 * WebSocket for everything else (send AND receive).
 *
 * BUGFIX (was GET /queue, keyed by accountId): the server has no way
 * to map accountId -> addresses (that link only exists in the
 * client's local IdentityStorage, by design -- Sealed Sender). Every
 * message gets enqueued by ChatWebSocketController under
 * "queue:" + address, where address is a mySessionId or an OPK hash
 * -- NEVER an accountId. Draining by "queue:" + accountId therefore
 * always missed, silently, since day one: this endpoint always
 * returned an empty list.
 *
 * FIX: the client now sends the full list of addresses it wants
 * drained (its established sessions' mySessionId, any
 * pendingOpkAddress still awaiting a reply, and every one of its own
 * unconsumed OPK addresses). The server has no way to verify that
 * list belongs to "this" account -- it doesn't need to, that's the
 * whole point of sealed sender / zero-knowledge routing. Auth is
 * still required to call this endpoint at all (prevents anonymous
 * scraping), it's just no longer used to build the Redis key.
 */
@RestController
@RequestMapping("/anonymouschat/sync")
@RequiredArgsConstructor
public class SyncController {

    private final StringRedisTemplate redisTemplate;

    // Hard cap regardless of what the client sends -- a session's
    // realistic upper bound is a handful of chat_sessions plus one
    // OPK batch (opkBatchSize on the client side, currently well
    // under three digits). 500 leaves generous headroom without
    // opening the door to someone using this endpoint to sweep large
    // ranges of guessed/brute-forced addresses in one call.
    private static final int MAX_ADDRESSES_PER_REQUEST = 500;

    @PostMapping("/queue")
    public ResponseEntity<List<String>> drainQueue(@RequestBody SubscribeAddressesRequestDto request) {
        List<String> addresses = request.addresses();
        if (addresses == null || addresses.isEmpty()) {
            return ResponseEntity.ok(List.of());
        }
        if (addresses.size() > MAX_ADDRESSES_PER_REQUEST) {
            addresses = addresses.subList(0, MAX_ADDRESSES_PER_REQUEST);
        }

        List<String> envelopes = new ArrayList<>();

        for (String address : addresses) {
            if (address == null || address.isBlank()) continue;

            String redisKey = "queue:" + address;
            String envelope;
            // leftPop saca y elimina el elemento de la RAM al mismo tiempo.
            // Si llega un mensaje nuevo mientras esto corre, se queda en la cola de forma segura.
            while ((envelope = redisTemplate.opsForList().leftPop(redisKey)) != null) {
                envelopes.add(envelope);
            }
        }

        return ResponseEntity.ok(envelopes);
    }
}