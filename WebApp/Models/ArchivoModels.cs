using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class ArchivoItem
    {
        public int Id { get; set; }
        public string Tipo { get; set; } = string.Empty;       // contrato | foto | pintura
        public string Nombre { get; set; } = string.Empty;
        public string Propietario { get; set; } = string.Empty;
        public DateTime Fecha { get; set; }
        public List<string> Destinatarios { get; set; } = new();
        public List<string> Firmantes { get; set; } = new();
        // usuario -> rol (cliente | artista | abogado) de cada destinatario
        public Dictionary<string, string> Roles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public class UsuarioOpcion
    {
        public string Usuario { get; set; } = string.Empty;
        public string Nombre { get; set; } = string.Empty;
    }

    public class SubirArchivoViewModel
    {
        [Required(ErrorMessage = "Elige el tipo de archivo")]
        public string? Tipo { get; set; }

        [Required(ErrorMessage = "Selecciona un archivo")]
        public IFormFile? Archivo { get; set; }

        // La otra parte (si eres cliente -> el artista; si eres artista -> el cliente)
        public string? Contraparte { get; set; }

        // Solo para contratos
        public string? Abogado { get; set; }

        // ---- datos para pintar el formulario (no vienen del usuario) ----
        public string Rol { get; set; } = string.Empty;
        public List<string> TiposPermitidos { get; set; } = new();
        public List<UsuarioOpcion> Contrapartes { get; set; } = new();
        public List<UsuarioOpcion> Abogados { get; set; } = new();
        public string EtiquetaContraparte => Rol == "cliente" ? "Artista" : "Cliente";
    }

    public class DetalleArchivoViewModel
    {
        public ArchivoItem Archivo { get; set; } = new();
        public string UsuarioActual { get; set; } = string.Empty;
        public string Rol { get; set; } = string.Empty;
        public bool EsPropietario { get; set; }
        public bool PuedeFirmar { get; set; }
        public bool PuedeAbrir { get; set; }
        public List<string> Pendientes { get; set; } = new();
    }
}
