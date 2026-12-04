package Cripto;

import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.sql.*;



public class AlmacenBD implements AlmacenLlaves {

    private final String url, usuario, password;
    public AlmacenBD(String url, String usuario, String password) {
        this.url = url;
        this.usuario = usuario;
        this.password = password;
    }

    private Connection conectar() throws SQLException {
        return DriverManager.getConnection(url, usuario, password);
    }

    @Override
    public void guardar(String id, KeyPair firma, KeyPair cifrado) throws Exception {
        String sql = "MERGE LlaveUsuario WITH (HOLDLOCK) AS d "
                + "USING (VALUES (?, ?, ?)) AS s (Usuario, PubFirma, PubCifrado) "
                + "ON d.Usuario = s.Usuario "
                + "WHEN MATCHED THEN UPDATE SET PubFirma=s.PubFirma, PubCifrado=s.PubCifrado, Fecha=SYSUTCDATETIME() "
                + "WHEN NOT MATCHED THEN INSERT (Usuario, PubFirma, PubCifrado) "
                + "VALUES (s.Usuario, s.PubFirma, s.PubCifrado);";
        try (Connection c = conectar(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, id);
            ps.setBytes(2, firma.getPublic().getEncoded());
            ps.setBytes(3, cifrado.getPublic().getEncoded());
            ps.executeUpdate();
        }
    }

    @Override public PublicKey publicaFirma(String id) throws Exception { return pub(id, "PubFirma"); }
    @Override public PublicKey publicaCifrado(String id) throws Exception { return pub(id, "PubCifrado"); }
    @Override public PrivateKey privadaFirma(String id) throws Exception {
        throw new UnsupportedOperationException("La llave privada de firma se conserva solo en IndexedDB del navegador");
    }
    @Override public PrivateKey privadaCifrado(String id) throws Exception {
        throw new UnsupportedOperationException("La llave privada de cifrado se conserva solo en IndexedDB del navegador");
    }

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

}
