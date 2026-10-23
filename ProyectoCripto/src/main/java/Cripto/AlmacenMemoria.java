package Cripto;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Solo para probar el servicio sin SQL Server (CRIPTO_ALMACEN=memoria). Se pierde al apagar. */
public class AlmacenMemoria implements AlmacenLlaves {
    private record Par(KeyPair firma, KeyPair cifrado) {}
    private final Map<String, Par> datos = new ConcurrentHashMap<>();

    private Par get(String id) {
        Par p = datos.get(id);
        if (p == null) throw new IllegalStateException("No existen las llaves de '" + id + "'");
        return p;
    }

    public void guardar(String id, KeyPair firma, KeyPair cifrado) { datos.put(id, new Par(firma, cifrado)); }
    public PublicKey publicaFirma(String id) { return get(id).firma().getPublic(); }
    public PublicKey publicaCifrado(String id) { return get(id).cifrado().getPublic(); }
    public PrivateKey privadaFirma(String id) { return get(id).firma().getPrivate(); }
    public PrivateKey privadaCifrado(String id) { return get(id).cifrado().getPrivate(); }
}
