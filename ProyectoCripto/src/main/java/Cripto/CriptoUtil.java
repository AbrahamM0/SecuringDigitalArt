package Cripto;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.*;

public class CriptoUtil {

    // Generación de llaves
    public static KeyPair generarRSA() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

        public static SecretKey generarAES() throws Exception {
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(256);
            return kg.generateKey();
        }

    // SHA-256
    public static byte[] sha256(byte[] datos) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(datos);
    }

    //  AES-256-CTR
    public static byte[] iv() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);   // IV nuevo por cada cifrado, nunca reutilizar con la misma clave
        return iv;
    }

    public static byte[] aesCtr(int modo, SecretKey k, byte[] iv, byte[] datos) throws Exception {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(modo, k, new IvParameterSpec(iv));   // Cipher.ENCRYPT_MODE o DECRYPT_MODE
        return c.doFinal(datos);
    }

    //  RSA-OAEP (proteger clave AES)
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    public static byte[] envolverClave(SecretKey aes, PublicKey pub) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
        c.init(Cipher.ENCRYPT_MODE, pub, OAEP);
        return c.doFinal(aes.getEncoded());
    }

    public static SecretKey desenvolverClave(byte[] envuelta, PrivateKey priv) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
        c.init(Cipher.DECRYPT_MODE, priv, OAEP);
        return new SecretKeySpec(c.doFinal(envuelta), "AES");
    }

    //  RSA-PSS
    private static PSSParameterSpec pss() {
        return new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
    }

    public static byte[] firmar(byte[] datos, PrivateKey priv) throws Exception {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(pss());
        s.initSign(priv);
        s.update(datos);
        return s.sign();
    }

    public static boolean verificar(byte[] datos, byte[] firma, PublicKey pub) throws Exception {
        Signature s = Signature.getInstance("RSASSA-PSS");
        s.setParameter(pss());
        s.initVerify(pub);
        s.update(datos);
        return s.verify(firma);
    }
}