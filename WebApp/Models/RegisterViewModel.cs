using System.ComponentModel;
using System.ComponentModel.DataAnnotations;

namespace WebApp.Models
{
    public class RegisterViewModel
    {
        [Required(ErrorMessage = "El nombre es obligatorio")]
        [DisplayName("Nombre")]
        [StringLength(100, MinimumLength = 2, ErrorMessage = "El nombre debe tener entre 2 y 100 caracteres")]
        public string? Nombre { get; set; }

        [Required(ErrorMessage = "El usuario es obligatorio")]
        [DisplayName("Usuario")]
        [StringLength(15, MinimumLength = 3, ErrorMessage = "El usuario debe tener entre 3 y 15 caracteres")]
        [RegularExpression(@"^[a-zA-Z0-9._-]+$", ErrorMessage = "El usuario solo puede contener letras, numeros, punto, guion y guion bajo")]
        public string? usuario { get; set; }

        [Required(ErrorMessage = "El telefono es obligatorio")]
        [DisplayName("Telefono")]
        [Phone(ErrorMessage = "Ingresa un telefono valido")]
        [StringLength(20, ErrorMessage = "El telefono no puede superar 20 caracteres")]
        public string? Telefono { get; set; }

        [Required(ErrorMessage = "El correo es obligatorio")]
        [DisplayName("Correo")]
        [EmailAddress(ErrorMessage = "Ingresa un correo valido")]
        [StringLength(100, ErrorMessage = "El correo no puede superar 100 caracteres")]
        public string? Correo { get; set; }

        [Required(ErrorMessage = "Selecciona tu rol")]
        [DisplayName("Rol")]
        [RegularExpression("^(cliente|artista|abogado)$", ErrorMessage = "Rol invalido")]
        public string? Rol { get; set; }

        [Required(ErrorMessage = "Selecciona un metodo de confirmacion")]
        [DisplayName("Metodo de confirmacion")]
        [RegularExpression("^(correo|whatsapp)$", ErrorMessage = "Metodo de confirmacion invalido")]
        public string? MetodoConfirmacion { get; set; }

        [Required(ErrorMessage = "La contraseña es obligatoria")]
        [DisplayName("Contraseña")]
        [StringLength(72, MinimumLength = 8, ErrorMessage = "La contraseña debe tener al menos 8 caracteres")]
        [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).+$", ErrorMessage = "La contraseña debe incluir mayuscula, minuscula y numero")]
        [DataType(DataType.Password)]
        public string? password { get; set; }

        [Required(ErrorMessage = "Confirma la contraseña")]
        [DisplayName("Confirmar contraseña")]
        [DataType(DataType.Password)]
        [Compare(nameof(password), ErrorMessage = "Las contraseñas no coinciden")]
        public string? ConfirmPassword { get; set; }
    }
}
