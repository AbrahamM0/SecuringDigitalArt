package Cripto;

import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

public class Prueba {

    // ---------- Llaves en archivos (en la web: AlmacenBD) ----------
    static class AlmacenArchivos implements AlmacenLlaves {
        static final Path DIR = Path.of("llaves");

        public void guardar(String id, KeyPair firma, KeyPair cifrado) throws Exception {
            Files.createDirectories(DIR);
            guardarPar(id + "_firma", firma);
            guardarPar(id + "_cifrado", cifrado);
        }

        private void guardarPar(String nombre, KeyPair kp) throws Exception {
            Files.write(DIR.resolve(nombre + ".pub"), kp.getPublic().getEncoded());
            Files.write(DIR.resolve(nombre + ".key"), kp.getPrivate().getEncoded());
        }

        public PublicKey publicaFirma(String id) throws Exception { return pub(id + "_firma"); }
        public PublicKey publicaCifrado(String id) throws Exception { return pub(id + "_cifrado"); }
        public PrivateKey privadaFirma(String id) throws Exception { return priv(id + "_firma"); }
        public PrivateKey privadaCifrado(String id) throws Exception { return priv(id + "_cifrado"); }

        private PublicKey pub(String nombre) throws Exception {
            Path p = DIR.resolve(nombre + ".pub");
            if (!Files.exists(p)) throw new IllegalStateException("No existen las llaves de '" + nombre + "'. Usa la opción 1.");
            return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(p)));
        }

        private PrivateKey priv(String nombre) throws Exception {
            Path p = DIR.resolve(nombre + ".key");
            if (!Files.exists(p)) throw new IllegalStateException("No existen las llaves de '" + nombre + "'. Usa la opción 1.");
            return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(p)));
        }
    }

    // ---------- Menú de consola (en la web: controladores) ----------
    static final Scanner in = new Scanner(System.in);
    static final Servicios servicios = new Servicios(new AlmacenArchivos());

    public static void main(String[] args) {
        while (true) {
            System.out.println("\n=== PINTURAS SEGURAS (demo criptográfica) ===");
            System.out.println("1. Generar llaves");
            System.out.println("2. Cifrar archivo");
            System.out.println("3. Firmar archivo cifrado");
            System.out.println("4. Descifrar y autenticar");
            System.out.println("5. Simular ataque (alterar 1 bit de un .cif)");
            System.out.println("0. Salir");
            System.out.print("> ");
            try {
                switch (in.nextLine().trim()) {
                    case "1" -> {
                        String id = pedir("¿Para quién? (cliente / artista / abogado)");
                        servicios.generarLlaves(id);
                        System.out.println("Llaves generadas para: " + id);
                    }
                    case "2" -> {
                        Path archivo = pedirRuta("Nombre o ruta del archivo a cifrar");
                        List<String> dest = pedirLista("¿Quiénes podrán abrirlo? (separados por coma)");
                        byte[] cif = servicios.cifrar(Files.readAllBytes(archivo),
                                archivo.getFileName().toString(), dest);
                        Path salida = archivo.resolveSibling(archivo.getFileName() + ".cif");
                        Files.write(salida, cif);
                        System.out.println("Archivo cifrado: " + salida);
                    }
                    case "3" -> {
                        Path cif = pedirRuta("Nombre o ruta del archivo .cif");
                        String firmante = pedir("¿Quién firma?");
                        byte[] firma = servicios.firmar(Files.readAllBytes(cif), firmante);
                        Path salida = rutaFirma(cif, firmante);
                        Files.write(salida, firma);
                        System.out.println("Firma guardada en: " + salida);
                    }
                    case "4" -> {
                        Path cif = pedirRuta("Nombre o ruta del archivo .cif");
                        String receptor = pedir("¿Quién lo abre?");
                        List<String> firmantes = pedirLista("¿De quién(es) verificar la firma? (separados por coma)");
                        Map<String, byte[]> firmas = new LinkedHashMap<>();
                        for (String f : firmantes) {
                            Path pf = rutaFirma(cif, f);
                            if (!Files.exists(pf))
                                throw new SecurityException("Falta la firma de '" + f + "' (" + pf.getFileName() + ")");
                            firmas.put(f, Files.readAllBytes(pf));
                        }
                        Servicios.Abierto a = servicios.descifrarYAutenticar(
                                Files.readAllBytes(cif), receptor, firmas);
                        for (String f : firmantes) System.out.println("   Firma de " + f + ": VÁLIDA");
                        Path salida = cif.resolveSibling("descifrado_" + a.nombre);
                        Files.write(salida, a.contenido);
                        System.out.println("Archivo descifrado y autenticado: " + salida);
                    }
                    case "5" -> {
                        Path cif = pedirRuta("Nombre o ruta del archivo .cif a alterar");
                        byte[] b = Files.readAllBytes(cif);
                        b[b.length / 2] ^= 1;
                        Files.write(cif, b);
                        System.out.println("Se alteró 1 bit. Ahora intenta la opción 4.");
                    }
                    case "0" -> { return; }
                    default -> System.out.println("Opción no válida");
                }
            } catch (SecurityException e) {
                System.out.println("\n[SEGURIDAD] " + e.getMessage());
            } catch (Exception e) {
                System.out.println("\n[ERROR] " + e.getMessage());
            }
        }
    }

    // ---------- Utilidades de consola ----------
    static Path rutaFirma(Path cif, String id) {
        return cif.resolveSibling(cif.getFileName() + "." + id + ".firma");
    }

    static String pedir(String msg) {
        System.out.print(msg + ": ");
        return in.nextLine().trim().toLowerCase();
    }

    static List<String> pedirLista(String msg) {
        System.out.print(msg + ": ");
        List<String> lista = new ArrayList<>();
        for (String s : in.nextLine().split(",")) if (!s.isBlank()) lista.add(s.trim().toLowerCase());
        return lista;
    }

    static Path pedirRuta(String msg) {
        System.out.print(msg + ": ");
        String s = in.nextLine().trim();
        if (s.length() > 1 && s.startsWith("\"") && s.endsWith("\""))
            s = s.substring(1, s.length() - 1);
        return Path.of(s);
    }
}