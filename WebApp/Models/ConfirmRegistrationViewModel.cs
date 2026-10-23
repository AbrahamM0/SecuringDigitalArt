using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class ConfirmRegistrationViewModel
    {
        [Required(ErrorMessage = "Ingresa el codigo de confirmacion")]
        [StringLength(6, MinimumLength = 6, ErrorMessage = "El codigo debe tener 6 digitos")]
        public string? Codigo { get; set; }
    }
}
