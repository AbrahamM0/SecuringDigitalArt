package Cripto;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

/**
 * Servicio HTTP que expone tu clase Servicios (lo que antes era el menú de Prueba.java).
 * Solo usa el JDK: sin frameworks. Escucha únicamente en 127.0.0.1.
 *
 *   POST /api/llaves/{id}                              -> JSON {"id","creada"}
 *   POST /api/cifrar?nombre=..&destinatarios=a,b       -> body: archivo plano      | respuesta: contenedor
 *   POST /api/firmar?firmante=..                       -> body: contenedor         | respuesta: firma
 *   POST /api/descifrar?receptor=..&firmas=u:b64url,.. -> body: contenedor         | respuesta: archivo plano
 *   GET  /api/salud
 * Todas exigen la cabecera X-Api-Key.
 */
public class ServidorCripto {

    private static final Pattern ID_VALIDO = Pattern.compile("^[a-z0-9_.@-]{1,50}$");

    private final Servicios servicios;
    private final AlmacenLlaves almacen;
    private final byte[] apiKey;

    public ServidorCripto(Servicios servicios, AlmacenLlaves almacen, String apiKey) {
        this.servicios = servicios;
        this.almacen = almacen;
        this.apiKey = apiKey.getBytes(StandardCharsets.UTF_8);
    }

    // ===================== arranque =====================
    public static void main(String[] args) throws Exception {
        String apiKey = env("CRIPTO_API_KEY", "");
        if (apiKey.isBlank())
            throw new IllegalStateException("Falta CRIPTO_API_KEY (un texto largo y aleatorio; el MVC debe usar el mismo)");

        AlmacenLlaves almacen = switch (env("CRIPTO_ALMACEN", "bd")) {
            case "memoria" -> new AlmacenMemoria();
            default -> new AlmacenBD(
                    env("DB_URL", "jdbc:sqlserver://localhost:1433;databaseName=proyectoCripto;encrypt=true;trustServerCertificate=true"),
                    env("DB_USER", "sa"), env("DB_PASSWORD", ""), env("CRIPTO_MASTER_KEY", ""));
        };

        int puerto = Integer.parseInt(env("CRIPTO_PORT", "8081"));
        ServidorCripto s = new ServidorCripto(new Servicios(almacen), almacen, apiKey);

        HttpServer http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), puerto), 0);
        http.createContext("/api/", s::atender);
        http.setExecutor(Executors.newFixedThreadPool(8));   // generar RSA tarda ~1 s; no bloquear todo
        http.start();
        System.out.println("Servicio criptográfico en http://127.0.0.1:" + puerto + "/api/  (almacén: "
                + env("CRIPTO_ALMACEN", "bd") + ")");
    }

    private static String env(String k, String def) {
        String v = System.getenv(k);
        return v == null ? def : v;
    }

    // ===================== atención =====================
    private void atender(HttpExchange ex) throws IOException {
        try {
            String recibida = ex.getRequestHeaders().getFirst("X-Api-Key");
            if (recibida == null || !MessageDigest.isEqual(apiKey, recibida.getBytes(StandardCharsets.UTF_8))) {
                ex.sendResponseHeaders(401, -1);
                return;
            }

            String ruta = ex.getRequestURI().getPath();
            String metodo = ex.getRequestMethod();
            Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());

            if (metodo.equals("GET") && ruta.equals("/api/salud")) {
                json(ex, 200, "{\"estado\":\"ok\"}");

            } else if (metodo.equals("POST") && ruta.startsWith("/api/llaves/")) {
                String id = id(ruta.substring("/api/llaves/".length()));
                boolean existe = almacen.existen(id);
                if (!existe) servicios.generarLlaves(id);
                json(ex, 200, "{\"id\":\"" + id + "\",\"creada\":" + !existe + "}");

            } else if (metodo.equals("POST") && ruta.equals("/api/cifrar")) {
                byte[] plano = ex.getRequestBody().readAllBytes();
                List<String> dest = new ArrayList<>();
                for (String d : requerido(q, "destinatarios").split(","))
                    if (!d.isBlank() && !dest.contains(id(d))) dest.add(id(d));
                if (dest.isEmpty()) throw new IllegalArgumentException("Se necesita al menos un destinatario");
                binario(ex, servicios.cifrar(plano, requerido(q, "nombre"), dest), null);

            } else if (metodo.equals("POST") && ruta.equals("/api/firmar")) {
                byte[] contenedor = ex.getRequestBody().readAllBytes();
                binario(ex, servicios.firmar(contenedor, id(requerido(q, "firmante"))), null);

            } else if (metodo.equals("POST") && ruta.equals("/api/descifrar")) {
                byte[] contenedor = ex.getRequestBody().readAllBytes();
                Map<String, byte[]> firmas = new LinkedHashMap<>();
                for (String par : requerido(q, "firmas").split(",")) {
                    if (par.isBlank()) continue;
                    String[] p = par.split(":", 2);
                    if (p.length != 2) throw new IllegalArgumentException("Formato de firmas inválido");
                    firmas.put(id(p[0]), Base64.getUrlDecoder().decode(p[1]));
                }
                if (firmas.isEmpty()) throw new SecurityException("No hay firmas que verificar");
                Servicios.Abierto a = servicios.descifrarYAutenticar(contenedor, id(requerido(q, "receptor")), firmas);
                binario(ex, a.contenido, URLEncoder.encode(a.nombre, StandardCharsets.UTF_8));

            } else {
                ex.sendResponseHeaders(404, -1);
            }

        } catch (SecurityException e) {                 // firma inválida, archivo alterado, no es destinatario
            json(ex, 403, "{\"tipo\":\"seguridad\",\"mensaje\":" + str(e.getMessage()) + "}");
        } catch (IllegalArgumentException e) {
            json(ex, 400, "{\"tipo\":\"solicitud\",\"mensaje\":" + str(e.getMessage()) + "}");
        } catch (Exception e) {
            e.printStackTrace();
            json(ex, 500, "{\"tipo\":\"error\",\"mensaje\":" + str(e.getMessage()) + "}");
        } finally {
            ex.close();
        }
    }

    // ===================== utilidades =====================
    private static String id(String s) {
        String v = s == null ? "" : s.trim().toLowerCase();
        if (!ID_VALIDO.matcher(v).matches()) throw new IllegalArgumentException("Identificador inválido: '" + s + "'");
        return v;
    }

    private static String requerido(Map<String, String> q, String k) {
        String v = q.get(k);
        if (v == null || v.isBlank()) throw new IllegalArgumentException("Falta el parámetro '" + k + "'");
        return v;
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> m = new HashMap<>();
        if (raw == null) return m;
        for (String par : raw.split("&")) {
            int i = par.indexOf('=');
            if (i < 0) continue;
            m.put(URLDecoder.decode(par.substring(0, i), StandardCharsets.UTF_8),
                  URLDecoder.decode(par.substring(i + 1), StandardCharsets.UTF_8));
        }
        return m;
    }

    private static String str(String s) {
        if (s == null) return "\"\"";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> { if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
            }
        }
        return b.append('"').toString();
    }

    private static void json(HttpExchange ex, int codigo, String cuerpo) throws IOException {
        byte[] b = cuerpo.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(codigo, b.length);
        ex.getResponseBody().write(b);
    }

    private static void binario(HttpExchange ex, byte[] datos, String nombreCodificado) throws IOException {
        ex.getResponseHeaders().set("Content-Type", "application/octet-stream");
        if (nombreCodificado != null) ex.getResponseHeaders().set("X-Nombre-Archivo", nombreCodificado);
        ex.sendResponseHeaders(200, datos.length);
        ex.getResponseBody().write(datos);
    }
}
