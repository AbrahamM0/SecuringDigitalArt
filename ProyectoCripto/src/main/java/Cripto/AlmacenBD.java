package Cripto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;
import java.util.Base64;

/**
 * AlmacenLlaves sobre SQL Server (tabla LlaveUsuario).
 * Las llaves públicas se guardan tal cual; las privadas se guardan CIFRADAS
 * con AES-GCM usando una llave maestra que vive fuera de la BD (variable CRIPTO_MASTER_KEY).
 */
public class AlmacenBD implements AlmacenLlaves {

    private final String url, usuario, password;
    private final SecretKeySpec maestra;

    public AlmacenBD(String url, String usuario, String password, String masterKeyBase64) {
        this.url = url;
        this.usuario = usuario;
        this.password = password;
        this.maestra = cargarMaestra(masterKeyBase64);
    }

    private static SecretKeySpec cargarMaestra(String b64) {
        if (b64 == null || b64.isBlank()) {
            byte[] nueva = new byte[32];
            new SecureRandom().nextBytes(nueva);
            throw new IllegalStateException(
                    "Falta CRIPTO_MASTER_KEY. Puedes usar esta (guárdala; si la pierdes no podrás abrir las llaves privadas): "
                            + Base64.getEncoder().encodeToString(nueva));
        }
        byte[] k = Base64.getDecoder().decode(b64.trim());
        if (k.length != 32) throw new IllegalStateException("CRIPTO_MASTER_KEY debe ser de 32 bytes en Base64");
        return new SecretKeySpec(k, "AES");
    }

    private Connection conectar() throws SQLException {
        return DriverManager.getConnection(url, usuario, password);
    }

    @Override
    public void guardar(String id, KeyPair firma, KeyPair cifrado) throws Exception {
        String sql = "INSERT INTO LlaveUsuario (Usuario, PubFirma, PrivFirma, PubCifrado, PrivCifrado) VALUES (?,?,?,?,?)";
        try (Connection c = conectar(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, id);
            ps.setBytes(2, firma.getPublic().getEncoded());
            ps.setBytes(3, envolver(firma.getPrivate().getEncoded()));
            ps.setBytes(4, cifrado.getPublic().getEncoded());
            ps.setBytes(5, envolver(cifrado.getPrivate().getEncoded()));
            ps.executeUpdate();
        }
    }

    @Override public PublicKey publicaFirma(String id) throws Exception { return pub(id, "PubFirma"); }
    @Override public PublicKey publicaCifrado(String id) throws Exception { return pub(id, "PubCifrado"); }
    @Override public PrivateKey privadaFirma(String id) throws Exception { return priv(id, "PrivFirma"); }
    @Override public PrivateKey privadaCifrado(String id) throws Exception { return priv(id, "PrivCifrado"); }

    private byte[] columna(String id, String col) throws SQLException {
        // col viene siempre de constantes de esta clase, nunca del usuario
        try (Connection c = conectar();
             PreparedStatement ps = c.prepareStatement("SELECT " + col + " FROM LlaveUsuario WHERE Usuario = ?")) {
            ps.setString(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new IllegalStateException("No existen las llaves de '" + id + "'");
                return rs.getBytes(1);
            }
        }
    }

    private PublicKey pub(String id, String col) throws Exception {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(columna(id, col)));
    }

    private PrivateKey priv(String id, String col) throws Exception {
        byte[] plano = desenvolver(columna(id, col));
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(plano));
    }

    // ---- Protección de llaves privadas en reposo: iv(12) || AES-GCM(llave) ----
    private byte[] envolver(byte[] datos) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, maestra, new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(datos);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    private byte[] desenvolver(byte[] datos) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, maestra, new GCMParameterSpec(128, datos, 0, 12));
        return c.doFinal(datos, 12, datos.length - 12);
    }
}
