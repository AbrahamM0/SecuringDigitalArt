package Cripto;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

public interface AlmacenLlaves {
    void guardar(String id, KeyPair firma, KeyPair cifrado) throws Exception;
    PublicKey publicaFirma(String id) throws Exception;
    PublicKey publicaCifrado(String id) throws Exception;
    PrivateKey privadaFirma(String id) throws Exception;
    PrivateKey privadaCifrado(String id) throws Exception;

    // ¿ya tiene llaves este usuario? (no rompe a quien ya implementaba la interfaz)
    default boolean existen(String id) {
        try { publicaFirma(id); return true; } catch (Exception e) { return false; }
    }
}