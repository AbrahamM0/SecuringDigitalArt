using System.Net;
using System.Text.Json;

namespace WebApp.Services
{
    /// <summary>Error devuelto por el servicio Java. EsSeguridad = firma inválida / archivo alterado / no autorizado.</summary>
    public class CriptoException : Exception
    {
        public bool EsSeguridad { get; }
        public CriptoException(string mensaje, bool esSeguridad) : base(mensaje) { EsSeguridad = esSeguridad; }
    }

    /// <summary>Cliente HTTP del servicio criptográfico en Java (ProyectoCripto).</summary>
    public class CriptoClient
    {
        private readonly HttpClient _http;

        public CriptoClient(HttpClient http) { _http = http; }

        /// <summary>Crea las llaves RSA del usuario si todavía no existen.</summary>
        public async Task AsegurarLlavesAsync(string id)
        {
            using var resp = await _http.PostAsync($"api/llaves/{Uri.EscapeDataString(Norm(id))}", null);
            await ValidarAsync(resp);
        }

        /// <summary>AES-256-CTR al archivo + RSA-OAEP de la llave AES por destinatario. Devuelve el contenedor.</summary>
        public async Task<byte[]> CifrarAsync(byte[] plano, string nombre, IEnumerable<string> destinatarios)
        {
            string dest = string.Join(",", destinatarios.Select(Norm));
            string url = $"api/cifrar?nombre={Uri.EscapeDataString(nombre)}&destinatarios={Uri.EscapeDataString(dest)}";
            using var resp = await _http.PostAsync(url, Contenido(plano));
            await ValidarAsync(resp);
            return await resp.Content.ReadAsByteArrayAsync();
        }

        /// <summary>RSA-PSS sobre el contenedor completo con la llave privada del firmante.</summary>
        public async Task<byte[]> FirmarAsync(byte[] contenedor, string firmante)
        {
            using var resp = await _http.PostAsync($"api/firmar?firmante={Uri.EscapeDataString(Norm(firmante))}", Contenido(contenedor));
            await ValidarAsync(resp);
            return await resp.Content.ReadAsByteArrayAsync();
        }

        /// <summary>Verifica TODAS las firmas y solo entonces descifra. Lanza CriptoException(EsSeguridad) si algo falla.</summary>
        public async Task<(string Nombre, byte[] Contenido)> DescifrarAsync(
            byte[] contenedor, string receptor, IDictionary<string, byte[]> firmas)
        {
            string f = string.Join(",", firmas.Select(p => Norm(p.Key) + ":" + Base64Url(p.Value)));
            string url = $"api/descifrar?receptor={Uri.EscapeDataString(Norm(receptor))}&firmas={Uri.EscapeDataString(f)}";
            using var resp = await _http.PostAsync(url, Contenido(contenedor));
            await ValidarAsync(resp);

            string nombre = "archivo";
            if (resp.Headers.TryGetValues("X-Nombre-Archivo", out var v))
                nombre = WebUtility.UrlDecode(v.First());   // UrlDecode (no Unescape): el '+' es un espacio
            return (nombre, await resp.Content.ReadAsByteArrayAsync());
        }

        // ---------- utilidades ----------
        private static string Norm(string id) => id.Trim().ToLowerInvariant();

        private static ByteArrayContent Contenido(byte[] datos)
        {
            var c = new ByteArrayContent(datos);
            c.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
            return c;
        }

        private static string Base64Url(byte[] d) =>
            Convert.ToBase64String(d).Replace('+', '-').Replace('/', '_').TrimEnd('=');

        private static async Task ValidarAsync(HttpResponseMessage resp)
        {
            if (resp.IsSuccessStatusCode) return;

            if (resp.StatusCode == HttpStatusCode.Unauthorized)
                throw new CriptoException("El servicio criptográfico rechazó la API key (revisa Cripto:ApiKey).", false);

            string mensaje = $"Error {(int)resp.StatusCode} del servicio criptográfico.";
            try
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                if (doc.RootElement.TryGetProperty("mensaje", out var m)) mensaje = m.GetString() ?? mensaje;
            }
            catch (JsonException) { /* cuerpo no JSON: dejamos el mensaje genérico */ }

            throw new CriptoException(mensaje, resp.StatusCode == HttpStatusCode.Forbidden);
        }
    }
}
