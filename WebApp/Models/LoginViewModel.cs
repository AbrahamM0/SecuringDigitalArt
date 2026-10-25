using System.ComponentModel;
using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class LoginViewModel
    {
        [Required(ErrorMessage = "El usuario es obligatorio")]
        [DisplayName("Usuario")]
        [StringLength(15, MinimumLength = 3, ErrorMessage = "El usuario debe tener entre 3 y 15 caracteres")]
        [RegularExpression(@"^[a-zA-Z0-9._-]+$", ErrorMessage = "El usuario solo puede contener letras, numeros, punto, guion y guion bajo")]
        public string? usuario { get; set; }

        [Required(ErrorMessage = "La contraseña es obligatoria")]
        [DisplayName("Contraseña")]
        [DataType(DataType.Password)]
        public string? password { get; set; }
    }
}
