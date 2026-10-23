using System.ComponentModel;
using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class ForgotPasswordViewModel
    {
        [Required(ErrorMessage = "El usuario es obligatorio")]
        [DisplayName("Usuario")]
        public string? usuario { get; set; }

        [Required(ErrorMessage = "Selecciona un metodo")]
        [DisplayName("Metodo de recuperacion")]
        [RegularExpression("^(correo|whatsapp)$", ErrorMessage = "Metodo de recuperacion invalido")]
        public string? MetodoConfirmacion { get; set; }

        [DisplayName("Correo")]
        [EmailAddress(ErrorMessage = "Ingresa un correo valido")]
        public string? Correo { get; set; }

        [DisplayName("Telefono")]
        [Phone(ErrorMessage = "Ingresa un telefono valido")]
        public string? Telefono { get; set; }
    }
}
