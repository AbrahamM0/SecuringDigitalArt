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

        /// <summary>Comprueba que el usuario ya registró sus llaves públicas locales.</summary>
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

        // ---------- utilidades ----------
        private static string Norm(string id) => id.Trim().ToLowerInvariant();

        private static ByteArrayContent Contenido(byte[] datos)
        {
            var c = new ByteArrayContent(datos);
            c.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
            return c;
        }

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
