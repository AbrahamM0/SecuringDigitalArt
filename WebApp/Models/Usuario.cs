using System.ComponentModel;
using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class Usuario
    {
        public int? Id_usuario { get; set; }

        [DisplayName("Nombre")]
        [MaxLength(100)]
        public string? Nombre { get; set; }

        [DisplayName("Usuario")]
        [MaxLength(15)]
        public string? usuario { get; set; }

        [DisplayName("Telefono")]
        [MaxLength(20)]
        public string? telefono { get; set; }

        [DisplayName("Correo")]
        [MaxLength(100)]
        public string? correo { get; set; }

        [DisplayName("Contraseña")]
        [MaxLength(255)]
        public string? password { get; set; }

        [DisplayName("Rol")]
        public string? rol { get; set; }

        [DisplayName("Estatus")]
        public string? status { get; set; }
    }
}
