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

        [Required(ErrorMessage = "La nueva contraseña es obligatoria")]
        [DisplayName("Nueva contraseña")]
        [StringLength(72, MinimumLength = 8, ErrorMessage = "La contraseña debe tener al menos 8 caracteres")]
        [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).+$", ErrorMessage = "La contraseña debe incluir mayuscula, minuscula y numero")]
        [DataType(DataType.Password)]
        public string? NuevaPassword { get; set; }

        [Required(ErrorMessage = "Confirma la nueva contraseña")]
        [DisplayName("Confirmar contraseña")]
        [DataType(DataType.Password)]
        [Compare(nameof(NuevaPassword), ErrorMessage = "Las contraseñas no coinciden")]
        public string? ConfirmPassword { get; set; }
    }
}
