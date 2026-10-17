package com.anonymouschat.backend.config;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.support.DefaultHandshakeHandler;
import java.security.Principal;
import java.util.Map;
/**
 * Convierte el atributo "connectionId" (hash opaco del token anónimo
 * de un solo uso, ver AnonTokenHandshakeInterceptor) en un Principal
 * de verdad -- lo necesita la infraestructura STOMP de Spring para el
 * canal legado /user/queue/messages.
 *
 * ANTES: leía "userId" -- el accountId real verificado por JWT.
 * AHORA: lee "connectionId" -- un identificador efímero sin relación
 * reconstruible con ninguna cuenta. El server puede seguir sabiendo
 * "esta conexión está autenticada" sin saber jamás "esta conexión es
 * la cuenta X".
 */
public class WebSocketHandshakeHandler extends DefaultHandshakeHandler {
    @Override
    protected Principal determineUser(
            ServerHttpRequest request,
            WebSocketHandler wsHandler,
            Map<String, Object> attributes) {
        String connectionId = (String) attributes.get("connectionId");
        return () -> connectionId;
    }
}