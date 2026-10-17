package com.anonymouschat.backend.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;

/**
 * FIRMA CIEGA RSA (RSA-FDH) con rotación de clave por epoch.
 *
 * Cada "epoch" (ventana de EPOCH_MILLIS, actualmente 60s) tiene su
 * propio par de claves RSA. El cliente pide la clave pública vigente
 * (getCurrentPublicKey), ciega un token con ella, y el server firma
 * ese valor cegado (signBlinded) SIN poder ver el token real -- eso es
 * lo que hace imposible correlacionar "quién pidió este token" con
 * "quién se conectó al socket después con él".
 *
 * Las claves viven en Redis (no en memoria del proceso) a propósito:
 * si corrés más de una instancia del backend detrás de un load
 * balancer, todas tienen que poder firmar/verificar contra la MISMA
 * clave del epoch vigente -- si cada instancia generara la suya
 * propia, una petición de firma en la instancia A y una verificación
 * en la instancia B fallarían aunque todo esté bien.
 *
 * isEpochValid() acepta el epoch actual Y el inmediatamente anterior
 * (grace period) -- así un token pedido justo antes de que rote la
 * clave no se vuelve inservible antes de que el cliente alcance a
 * usarlo para conectar el socket.
 */
@Slf4j
@Service
public class BlindSignatureService {

    // ANTES: 60_000L (1 minuto) -- demasiado agresivo. El pool de
    // AnonToken se genera UNA VEZ por lote (8 tokens) y se consume de
    // a poco a lo largo de la sesión de 30 min del JWT (cada
    // reconexión gasta uno). Con epoch de 1 minuto y solo 1 de gracia,
    // cualquier token no usado dentro de los ~2 minutos posteriores a
    // su generación quedaba con epoch vencido -- que es exactamente lo
    // que viste en el log: tokens del lote inicial rechazados 22
    // epochs después.
    //
    // AHORA: 24 horas. El propósito real de rotar la clave de firma no
    // es "que cada token individual dure poco" -- es acotar el daño si
    // una clave privada se filtrara alguna vez, y evitar que queden
    // firmas válidas de claves muy viejas dando vueltas indefinidamente.
    // Rotar una vez al día cumple ese objetivo de sobra sin destruir la
    // usabilidad de un pool pensado para durar una sesión de 30 min.
    private static final long EPOCH_MILLIS = 24L * 60 * 60 * 1000; // 24 horas
    private static final int RSA_KEY_BITS = 2048;

    // TTL de las claves en Redis: current + grace anterior + margen --
    // se ajusta proporcional al nuevo EPOCH_MILLIS, mismo criterio que
    // antes (x4).
    private static final Duration KEY_TTL = Duration.ofMillis(EPOCH_MILLIS * 4);

    // Igual, proporcional al nuevo epoch.
    private static final Duration USED_TOKEN_TTL = Duration.ofMillis(EPOCH_MILLIS * 4);

    private final StringRedisTemplate redisTemplate;

    public BlindSignatureService(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    public record PublicKeyMaterial(String modulusN, String publicExponentE, long keyEpoch) {}

    public long currentEpoch() {
        return System.currentTimeMillis() / EPOCH_MILLIS;
    }

    /**
     * Acepta el epoch actual y el inmediatamente anterior -- ver nota
     * de grace period en el KDoc de la clase.
     */
    public boolean isEpochValid(long keyEpoch) {
        long current = currentEpoch();
        return keyEpoch == current || keyEpoch == current - 1;
    }

    public PublicKeyMaterial getCurrentPublicKey() {
        long epoch = currentEpoch();
        KeyPair keyPair = getOrCreateKeyPairForEpoch(epoch);
        RSAPublicKey pub = (RSAPublicKey) keyPair.getPublic();
        return new PublicKeyMaterial(
                toB64(pub.getModulus()),
                toB64(pub.getPublicExponent()),
                epoch
        );
    }

    /** Firma a ciegas el valor 'blinded' con la clave privada del epoch indicado. */
    public BigInteger signBlinded(BigInteger blinded, long keyEpoch) {
        KeyPair keyPair = loadKeyPairForEpoch(keyEpoch)
                .orElseThrow(() -> new IllegalArgumentException("Epoch de clave vencido o inexistente: " + keyEpoch));

        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) keyPair.getPrivate();
        BigInteger n = priv.getModulus();
        BigInteger d = priv.getPrivateExponent();

        if (blinded.compareTo(BigInteger.ZERO) <= 0 || blinded.compareTo(n) >= 0) {
            throw new IllegalArgumentException("Valor cegado fuera de rango para este módulo");
        }

        return blinded.modPow(d, n);
    }

    /**
     * Verifica (token, signature) contra la clave pública del epoch
     * dado. Usado en el handshake del WebSocket -- NO requiere ver el
     * JWT ni el accountId, solo confirma que ALGUIEN con un JWT
     * válido pidió esta firma en algún momento durante ese epoch.
     */
    public boolean verify(byte[] token, BigInteger signature, long keyEpoch) {
        Optional<KeyPair> keyPair = loadKeyPairForEpoch(keyEpoch);
        if (keyPair.isEmpty()) return false;

        RSAPublicKey pub = (RSAPublicKey) keyPair.get().getPublic();
        BigInteger n = pub.getModulus();
        BigInteger e = pub.getPublicExponent();

        BigInteger expected = hashToFullDomain(token, n);
        BigInteger recovered = signature.modPow(e, n);
        return recovered.equals(expected);
    }

    /**
     * Marca un token como consumido -- SETNX atómico. Si devuelve
     * false, el token YA se había usado antes (replay/reuso) y hay
     * que rechazar la conexión aunque la firma sea matemáticamente
     * válida. Esto es lo que hace que el token sea de UN SOLO USO --
     * la validez de la firma por sí sola no alcanza.
     */
    public boolean markTokenAsUsedOnce(byte[] token) {
        String redisKey = "blindsig:used:" + sha256Hex(token);
        Boolean firstUse = redisTemplate.opsForValue().setIfAbsent(redisKey, "1", USED_TOKEN_TTL);
        return Boolean.TRUE.equals(firstUse);
    }

    // ---- almacenamiento de claves por epoch ----

    private KeyPair getOrCreateKeyPairForEpoch(long epoch) {
        return loadKeyPairForEpoch(epoch).orElseGet(() -> generateAndStoreKeyPair(epoch));
    }

    private synchronized KeyPair generateAndStoreKeyPair(long epoch) {
        // Doble chequeo: puede que otra instancia ya la haya creado
        // mientras esperábamos acá (o entre el orElseGet y esta línea).
        Optional<KeyPair> existing = loadKeyPairForEpoch(epoch);
        if (existing.isPresent()) return existing.get();

        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(RSA_KEY_BITS);
            KeyPair keyPair = generator.generateKeyPair();

            String privB64 = Base64.getEncoder().encodeToString(keyPair.getPrivate().getEncoded());
            String pubB64 = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
            String serialized = privB64 + ":" + pubB64;

            // setIfAbsent (SETNX): si otra instancia del backend ya
            // generó y guardó la clave de este epoch un instante antes,
            // NO pisamos la suya -- usamos esa, para que todas las
            // instancias firmen/verifiquen contra la misma clave.
            Boolean stored = redisTemplate.opsForValue().setIfAbsent(redisKeyFor(epoch), serialized, KEY_TTL);

            if (Boolean.FALSE.equals(stored)) {
                return loadKeyPairForEpoch(epoch)
                        .orElseThrow(() -> new IllegalStateException(
                                "No se pudo leer la clave del epoch " + epoch + " recién guardada por otra instancia"));
            }

            log.info("🔑 Nueva clave RSA generada para epoch de firma ciega {}", epoch);
            return keyPair;
        } catch (Exception e) {
            throw new IllegalStateException("Fallo generando keypair RSA para firma ciega", e);
        }
    }

    private Optional<KeyPair> loadKeyPairForEpoch(long epoch) {
        String stored = redisTemplate.opsForValue().get(redisKeyFor(epoch));
        if (stored == null) return Optional.empty();

        try {
            String[] parts = stored.split(":", 2);
            byte[] privBytes = Base64.getDecoder().decode(parts[0]);
            byte[] pubBytes = Base64.getDecoder().decode(parts[1]);

            KeyFactory factory = KeyFactory.getInstance("RSA");
            PrivateKey priv = factory.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
            PublicKey pub = factory.generatePublic(new X509EncodedKeySpec(pubBytes));

            return Optional.of(new KeyPair(pub, priv));
        } catch (Exception e) {
            log.error("No se pudo deserializar el keypair del epoch {}", epoch, e);
            return Optional.empty();
        }
    }

    private String redisKeyFor(long epoch) {
        return "blindsig:keypair:" + epoch;
    }

    // ---- Full Domain Hash -- DEBE coincidir EXACTO con
    // BlindSignatureUtil.kt del cliente, byte a byte, o la
    // verificación siempre va a fallar ----

    public static BigInteger hashToFullDomain(byte[] token, BigInteger n) {
        try {
            int targetBytes = (n.bitLength() + 7) / 8;
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] output = new byte[targetBytes];

            int counter = 0;
            int offset = 0;
            while (offset < targetBytes) {
                digest.reset();
                digest.update(token);
                digest.update(String.valueOf(counter).getBytes("UTF-8"));
                byte[] chunk = digest.digest();
                int toCopy = Math.min(chunk.length, targetBytes - offset);
                System.arraycopy(chunk, 0, output, offset, toCopy);
                offset += toCopy;
                counter++;
            }

            output[0] = (byte) (output[0] & 0x7F);
            BigInteger result = new BigInteger(1, output).mod(n);
            if (result.compareTo(BigInteger.ONE) <= 0) {
                result = result.add(BigInteger.TWO);
            }
            return result;
        } catch (Exception e) {
            throw new IllegalStateException("Fallo calculando Full Domain Hash", e);
        }
    }

    private static String toB64(BigInteger value) {
        return Base64.getEncoder().encodeToString(value.toByteArray());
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