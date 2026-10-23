using System.ComponentModel;
using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class ResetPasswordViewModel
    {
        public string? Token { get; set; }

        [Required(ErrorMessage = "Ingresa el codigo de confirmacion")]
        [StringLength(6, MinimumLength = 6, ErrorMessage = "El codigo debe tener 6 digitos")]
        public string? Codigo { get; set; }

        [Required(ErrorMessage = "La nueva contrasena es obligatoria")]
        [DisplayName("Nueva contrasena")]
        [StringLength(72, MinimumLength = 8, ErrorMessage = "La contrasena debe tener al menos 8 caracteres")]
        [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).+$", ErrorMessage = "La contrasena debe incluir mayuscula, minuscula y numero")]
        [DataType(DataType.Password)]
        public string? NuevaPassword { get; set; }

        [Required(ErrorMessage = "Confirma la nueva contrasena")]
        [DisplayName("Confirmar contrasena")]
        [DataType(DataType.Password)]
        [Compare(nameof(NuevaPassword), ErrorMessage = "Las contrasenas no coinciden")]
        public string? ConfirmPassword { get; set; }
    }
}
