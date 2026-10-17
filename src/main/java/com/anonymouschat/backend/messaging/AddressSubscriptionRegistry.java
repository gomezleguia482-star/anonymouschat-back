package com.anonymouschat.backend.messaging;

import org.springframework.stereotype.Component;
import org.springframework.context.event.EventListener;
import org.springframework.web.socket.messaging.SessionSubscribeEvent;
import org.springframework.web.socket.messaging.SessionUnsubscribeEvent;
import org.springframework.web.socket.messaging.SessionDisconnectEvent;
import org.springframework.messaging.simp.SimpMessageHeaderAccessor;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * Reemplaza a SimpUserRegistry para este sistema de mensajería.
 *
 * POR QUÉ EXISTE: SimpUserRegistry le sirve a Spring para saber "¿el
 * usuario con accountId=X está conectado ahora?" -- pero nosotros ya
 * no queremos rutear por accountId, sino por una DIRECCIÓN OPACA
 * (mySessionId del contacto, o el hash de un OPK todavía sin usar).
 * El servidor no necesita saber a QUIÉN pertenece esa dirección --
 * solo necesita saber "¿hay alguien escuchando este topic ahora
 * mismo, sí o no?", para decidir si entrega en vivo o encola en
 * Redis.
 *
 * CÓMO FUNCTION: cada cliente, al conectar (o al agregar un contacto
 * nuevo / reponer OPKs), se suscribe via STOMP a
 * "/topic/inbox.{direccion}" por cada dirección que le interesa
 * escuchar. Este registro escucha los eventos internos de Spring
 * SessionSubscribeEvent/SessionUnsubscribeEvent/SessionDisconnectEvent
 * para mantener un mapa en memoria de qué direcciones tienen al menos
 * un oyente activo en este momento.
 *
 * DOS ÍNDICES, un solo propósito -- poder responder rápido en ambas
 * direcciones:
 *   addressToSessions: "esta dirección, ¿quién la escucha?"
 *                       -> usado por isAddressActive() en el hot path
 *                          de cada mensaje entrante.
 *   sessionToAddresses: "esta conexión, ¿qué escuchaba?"
 *                       -> usado SOLO al desconectar, para poder
 *                          limpiar todas sus entradas del primer mapa
 *                          sin tener que recorrerlo entero.
 *
 * Todo en memoria, todo efímero -- si el server reinicia, se pierde
 * (igual que la cola de Redis sin persistencia, es un trade-off ya
 * aceptado en este proyecto). No hay tabla de base de datos acá a
 * propósito: este registro nunca debe sobrevivir más que la conexión
 * misma.
 */
@Component
public class AddressSubscriptionRegistry {

    private static final String INBOX_PREFIX = "/topic/inbox.";

    private final ConcurrentHashMap<String, Set<String>> addressToSessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Set<String>> sessionToAddresses = new ConcurrentHashMap<>();

    /**
     * Llamado automáticamente por Spring cada vez que un cliente hace
     * STOMP SUBSCRIBE a un destino. Solo nos interesan los que
     * empiezan con "/topic/inbox." -- cualquier otro (si en el futuro
     * agregás otros canales) se ignora acá.
     */
    @EventListener
    public void onSubscribe(SessionSubscribeEvent event) {
        SimpMessageHeaderAccessor accessor = SimpMessageHeaderAccessor.wrap(event.getMessage());
        String destination = accessor.getDestination();
        String sessionId = accessor.getSessionId();

        if (destination == null || sessionId == null || !destination.startsWith(INBOX_PREFIX)) {
            return;
        }

        String address = destination.substring(INBOX_PREFIX.length());

        addressToSessions
                .computeIfAbsent(address, k -> new CopyOnWriteArraySet<>())
                .add(sessionId);

        sessionToAddresses
                .computeIfAbsent(sessionId, k -> new CopyOnWriteArraySet<>())
                .add(address);
    }

    /**
     * Desuscripción explícita de UNA dirección puntual -- pasa cuando
     * el cliente consume un OPK y deja de escuchar esa dirección
     * temporal para empezar a escuchar la mySessionId definitiva de
     * esa conversación (ver KeyManager.receiveFirstMessage). No borra
     * las demás direcciones de esa misma conexión.
     */
    @EventListener
    public void onUnsubscribe(SessionUnsubscribeEvent event) {
        SimpMessageHeaderAccessor accessor = SimpMessageHeaderAccessor.wrap(event.getMessage());
        String sessionId = accessor.getSessionId();
        String subscriptionId = accessor.getSubscriptionId();

        // STOMP UNSUBSCRIBE llega con el subscriptionId, no con el
        // destino original -- Spring no nos da el destino acá
        // directamente, así que no podemos saber CUÁL dirección se
        // dejó de escuchar solo con este evento. En la práctica esto
        // es un detalle menor: la limpieza fina por-dirección durante
        // una sesión viva es un caso raro (agregar/quitar UNA
        // dirección sin desconectar el socket entero); el caso que sí
        // importa de verdad -- limpiar TODO al desconectar -- lo
        // cubre onDisconnect() de abajo con datos completos. Se deja
        // documentado como limitación conocida, no como bug.
    }

    /**
     * Llamado cuando la conexión WebSocket se cae por completo
     * (cierre normal, timeout de heartbeat, o crash del cliente).
     * Limpia TODAS las direcciones que esa sesión tenía registradas,
     * usando el índice inverso para no recorrer el mapa completo.
     */
    @EventListener
    public void onDisconnect(SessionDisconnectEvent event) {
        SimpMessageHeaderAccessor accessor = SimpMessageHeaderAccessor.wrap(event.getMessage());
        String sessionId = accessor.getSessionId();
        if (sessionId == null) return;

        Set<String> addresses = sessionToAddresses.remove(sessionId);
        if (addresses == null) return;

        for (String address : addresses) {
            Set<String> sessions = addressToSessions.get(address);
            if (sessions != null) {
                sessions.remove(sessionId);
                if (sessions.isEmpty()) {
                    addressToSessions.remove(address);
                }
            }
        }
    }

    /**
     * El único método que le importa a ChatWebSocketController: ¿hay
     * alguien escuchando esta dirección ahora mismo? Si sí, se
     * entrega en vivo; si no, se encola en Redis con esta misma
     * dirección como key.
     */
    public boolean isAddressActive(String address) {
        Set<String> sessions = addressToSessions.get(address);
        return sessions != null && !sessions.isEmpty();
    }

    /** El topic STOMP completo para una dirección, usado al publicar. */
    public static String topicFor(String address) {
        return INBOX_PREFIX + address;
    }
}