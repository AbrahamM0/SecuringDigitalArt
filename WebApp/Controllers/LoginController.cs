using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Net.Mail;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using WebApp.Models;
using WebApp.Services;

namespace WebApp.Controllers
{
    public class LoginController : Controller
    {
        private const string PendingRegistrationSessionKey = "PendingRegistration";
        private const string PendingResetSessionKey = "PendingReset";
        private readonly IConfiguration _configuration;
        private readonly EmailService _emailService;

        public LoginController(IConfiguration configuration, EmailService emailService)
        {
            _configuration = configuration;
            _emailService = emailService;
        }

        [AllowAnonymous]
        public IActionResult Index()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToAction("Index", "Home");
            }

            return View();
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Index(LoginViewModel login)
        {
            if (!ModelState.IsValid)
                return View(login);

            using (SqlConnection conexion = new SqlConnection(GetConnectionString()))
            {
                conexion.Open();

                string query = @"
                    SELECT Id_usuario, nombre, usuario, password
                    FROM usuario
                    WHERE usuario = @usuario
                    AND LOWER(status) = 'activo'";

                using (SqlCommand cmd = new SqlCommand(query, conexion))
                {
                    cmd.Parameters.AddWithValue("@usuario", login.usuario);

                    using (var reader = cmd.ExecuteReader())
                    {
                        if (!reader.Read())
                        {
                            ModelState.AddModelError(string.Empty, "Usuario o contrasena invalida");
                            return View(login);
                        }

                        string storedPassword = reader["password"].ToString() ?? string.Empty;
                        if (!PasswordHashService.VerifyPassword(login.password!, storedPassword))
                        {
                            ModelState.AddModelError(string.Empty, "Usuario o contrasena invalida");
                            return View(login);
                        }

                        int userId = Convert.ToInt32(reader["Id_usuario"]);
                        string nombre = reader["nombre"].ToString() ?? string.Empty;
                        string usuario = reader["usuario"].ToString() ?? string.Empty;

                        var claims = new List<Claim>
                        {
                            new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
                            new Claim(ClaimTypes.Name, nombre),
                            new Claim("Usuario", usuario)
                        };

                        var claimsIdentity = new ClaimsIdentity(claims, "CookieAuth");
                        var authProperties = new AuthenticationProperties
                        {
                            IsPersistent = true,
                            ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8)
                        };

                        await HttpContext.SignInAsync(
                            "CookieAuth",
                            new ClaimsPrincipal(claimsIdentity),
                            authProperties);

                        HttpContext.Session.SetString("username", usuario);

                        return RedirectToAction("Index", "Home");
                    }
                }
            }
        }

        [AllowAnonymous]
        public IActionResult Register()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToAction("Index", "Home");
            }

            return View();
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(RegisterViewModel registro)
        {
            if (!ModelState.IsValid)
                return View(registro);

            if (UserExists(registro.usuario!, registro.Correo!))
            {
                ModelState.AddModelError(string.Empty, "El usuario o correo ya existe");
                return View(registro);
            }

            var pendingRegistration = new PendingRegistration
            {
                Nombre = registro.Nombre!,
                Usuario = registro.usuario!,
                Rol = registro.Rol!,
                Telefono = registro.Telefono!,
                Correo = registro.Correo!,
                PasswordHash = PasswordHashService.HashPassword(registro.password!),
                MetodoConfirmacion = registro.MetodoConfirmacion!,
                Codigo = GenerateCode(),
                Token = GenerateToken(),
                ExpiresUtc = DateTime.UtcNow.AddMinutes(15)
            };

            SaveSession(PendingRegistrationSessionKey, pendingRegistration);
            try
            {
                await SendDeliveryAsync(
                    pendingRegistration.MetodoConfirmacion,
                    pendingRegistration.MetodoConfirmacion == "correo" ? pendingRegistration.Correo : pendingRegistration.Telefono,
                    pendingRegistration.Codigo,
                    Url.Action("ConfirmEmail", "Login", new { token = pendingRegistration.Token }, Request.Scheme));
            }
            catch (SmtpException)
            {
                ModelState.AddModelError(string.Empty, "No se pudo enviar el correo. Revisa la configuracion SMTP de Brevo.");
                return View(registro);
            }
            catch (InvalidOperationException ex)
            {
                ModelState.AddModelError(string.Empty, ex.Message);
                return View(registro);
            }

            return RedirectToAction("ConfirmRegistration");
        }

        [AllowAnonymous]
        public IActionResult ConfirmRegistration()
        {
            PendingRegistration? pendingRegistration = GetSession<PendingRegistration>(PendingRegistrationSessionKey);
            if (pendingRegistration == null || pendingRegistration.ExpiresUtc < DateTime.UtcNow)
            {
                HttpContext.Session.Remove(PendingRegistrationSessionKey);
                TempData["RegistroError"] = "La confirmacion expiro. Inicia el registro nuevamente.";
                return RedirectToAction("Register");
            }

            ViewBag.MetodoConfirmacion = pendingRegistration.MetodoConfirmacion;
            ViewBag.Destino = pendingRegistration.MetodoConfirmacion == "correo"
                ? pendingRegistration.Correo
                : pendingRegistration.Telefono;

            return View(new ConfirmRegistrationViewModel());
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public IActionResult ConfirmRegistration(ConfirmRegistrationViewModel model)
        {
            PendingRegistration? pendingRegistration = GetSession<PendingRegistration>(PendingRegistrationSessionKey);
            if (pendingRegistration == null || pendingRegistration.ExpiresUtc < DateTime.UtcNow)
            {
                HttpContext.Session.Remove(PendingRegistrationSessionKey);
                ModelState.AddModelError(string.Empty, "La confirmacion expiro. Inicia el registro nuevamente.");
                return View(model);
            }

            if (!ModelState.IsValid)
                return View(model);

            if (!string.Equals(model.Codigo, pendingRegistration.Codigo, StringComparison.Ordinal))
            {
                ModelState.AddModelError(nameof(model.Codigo), "Codigo de confirmacion invalido");
                return View(model);
            }

            CreateUser(pendingRegistration);
            HttpContext.Session.Remove(PendingRegistrationSessionKey);
            TempData["RegistroExitoso"] = "Usuario registrado correctamente. Ya puedes iniciar sesion.";

            return RedirectToAction("Index");
        }

        [AllowAnonymous]
        public IActionResult ConfirmEmail(string token)
        {
            PendingRegistration? pendingRegistration = GetSession<PendingRegistration>(PendingRegistrationSessionKey);
            if (pendingRegistration == null
                || pendingRegistration.ExpiresUtc < DateTime.UtcNow
                || !string.Equals(token, pendingRegistration.Token, StringComparison.Ordinal))
            {
                HttpContext.Session.Remove(PendingRegistrationSessionKey);
                TempData["RegistroError"] = "El enlace de confirmacion no es valido o expiro.";
                return RedirectToAction("Register");
            }

            CreateUser(pendingRegistration);
            HttpContext.Session.Remove(PendingRegistrationSessionKey);
            TempData["RegistroExitoso"] = "Correo confirmado. Ya puedes iniciar sesion.";

            return RedirectToAction("Index");
        }

        [AllowAnonymous]
        public IActionResult ForgotPassword()
        {
            return View(new ForgotPasswordViewModel());
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ForgotPassword(ForgotPasswordViewModel model)
        {
            if (!ModelState.IsValid)
                return View(model);

            PendingReset? pendingReset = FindUserForReset(model);
            if (pendingReset == null)
            {
                ModelState.AddModelError(string.Empty, "No encontramos un usuario activo con esos datos");
                return View(model);
            }

            pendingReset.Codigo = GenerateCode();
            pendingReset.Token = GenerateToken();
            pendingReset.MetodoConfirmacion = model.MetodoConfirmacion!;
            pendingReset.Contacto = model.MetodoConfirmacion == "correo" ? model.Correo! : model.Telefono!;
            pendingReset.Verified = false;
            pendingReset.ExpiresUtc = DateTime.UtcNow.AddMinutes(15);

            SaveSession(PendingResetSessionKey, pendingReset);
            try
            {
                await SendDeliveryAsync(
                    pendingReset.MetodoConfirmacion,
                    pendingReset.Contacto,
                    pendingReset.Codigo,
                    Url.Action("ResetPassword", "Login", new { token = pendingReset.Token }, Request.Scheme));
            }
            catch (SmtpException)
            {
                ModelState.AddModelError(string.Empty, "No se pudo enviar el correo. Revisa la configuracion SMTP de Brevo.");
                return View(model);
            }
            catch (InvalidOperationException ex)
            {
                ModelState.AddModelError(string.Empty, ex.Message);
                return View(model);
            }

            if (pendingReset.MetodoConfirmacion == "correo")
                return RedirectToAction("ResetSent");

            return RedirectToAction("VerifyResetCode");
        }

        [AllowAnonymous]
        public IActionResult ResetSent()
        {
            return View();
        }

        [AllowAnonymous]
        public IActionResult VerifyResetCode()
        {
            return View(new ResetPasswordViewModel());
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public IActionResult VerifyResetCode(ResetPasswordViewModel model)
        {
            PendingReset? pendingReset = GetSession<PendingReset>(PendingResetSessionKey);
            if (pendingReset == null || pendingReset.ExpiresUtc < DateTime.UtcNow)
            {
                HttpContext.Session.Remove(PendingResetSessionKey);
                ModelState.AddModelError(string.Empty, "El codigo expiro. Solicita otro restablecimiento.");
                return View(model);
            }

            if (!string.Equals(model.Codigo, pendingReset.Codigo, StringComparison.Ordinal))
            {
                ModelState.AddModelError(nameof(model.Codigo), "Codigo de confirmacion invalido");
                return View(model);
            }

            pendingReset.Verified = true;
            SaveSession(PendingResetSessionKey, pendingReset);

            return RedirectToAction("ResetPassword");
        }

        [AllowAnonymous]
        public IActionResult ResetPassword(string? token)
        {
            PendingReset? pendingReset = GetSession<PendingReset>(PendingResetSessionKey);
            if (pendingReset == null || pendingReset.ExpiresUtc < DateTime.UtcNow)
            {
                HttpContext.Session.Remove(PendingResetSessionKey);
                TempData["ResetError"] = "La solicitud de restablecimiento expiro.";
                return RedirectToAction("ForgotPassword");
            }

            if (!string.IsNullOrWhiteSpace(token))
            {
                if (!string.Equals(token, pendingReset.Token, StringComparison.Ordinal))
                {
                    TempData["ResetError"] = "El enlace de restablecimiento no es valido.";
                    return RedirectToAction("ForgotPassword");
                }

                pendingReset.Verified = true;
                SaveSession(PendingResetSessionKey, pendingReset);
            }

            if (!pendingReset.Verified)
                return RedirectToAction("VerifyResetCode");

            return View(new ResetPasswordViewModel { Token = token, Codigo = pendingReset.Codigo });
        }

        [HttpPost]
        [AllowAnonymous]
        [ValidateAntiForgeryToken]
        public IActionResult ResetPassword(ResetPasswordViewModel model)
        {
            PendingReset? pendingReset = GetSession<PendingReset>(PendingResetSessionKey);
            if (pendingReset == null || pendingReset.ExpiresUtc < DateTime.UtcNow || !pendingReset.Verified)
            {
                HttpContext.Session.Remove(PendingResetSessionKey);
                ModelState.AddModelError(string.Empty, "La solicitud de restablecimiento no es valida.");
                return View(model);
            }

            ModelState.Remove(nameof(model.Codigo));
            if (!ModelState.IsValid)
                return View(model);

            UpdatePassword(pendingReset.IdUsuario, model.NuevaPassword!);
            HttpContext.Session.Remove(PendingResetSessionKey);
            TempData["RegistroExitoso"] = "Contrasena actualizada. Ya puedes iniciar sesion.";

            return RedirectToAction("Index");
        }

        [Authorize]
        public async Task<IActionResult> Logout()
        {
            await HttpContext.SignOutAsync("CookieAuth");
            HttpContext.Session.Clear();
            return RedirectToAction("Index", "Login");
        }

        private bool UserExists(string usuario, string correo)
        {
            using (SqlConnection conexion = new SqlConnection(GetConnectionString()))
            {
                conexion.Open();
                using (SqlCommand cmd = new SqlCommand("SELECT COUNT(*) FROM usuario WHERE usuario = @usuario OR correo = @correo", conexion))
                {
                    cmd.Parameters.AddWithValue("@usuario", usuario);
                    cmd.Parameters.AddWithValue("@correo", correo);
                    return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
                }
            }
        }

        private void CreateUser(PendingRegistration pendingRegistration)
        {
            if (UserExists(pendingRegistration.Usuario, pendingRegistration.Correo))
                return;

            using (SqlConnection conexion = new SqlConnection(GetConnectionString()))
            {
                conexion.Open();

                string insertQuery = @"
                    INSERT INTO usuario (nombre, usuario, telefono, correo, password, status, rol)
                    VALUES (@nombre, @usuario, @telefono, @correo, @password, 'activo', @rol)";

                using (SqlCommand cmd = new SqlCommand(insertQuery, conexion))
                {
                    cmd.Parameters.AddWithValue("@nombre", pendingRegistration.Nombre);
                    cmd.Parameters.AddWithValue("@usuario", pendingRegistration.Usuario);
                    cmd.Parameters.AddWithValue("@telefono", pendingRegistration.Telefono);
                    cmd.Parameters.AddWithValue("@correo", pendingRegistration.Correo);
                    cmd.Parameters.AddWithValue("@password", pendingRegistration.PasswordHash);
                    cmd.Parameters.AddWithValue("@rol", pendingRegistration.Rol);
                    cmd.ExecuteNonQuery();
                }
            }
        }

        private PendingReset? FindUserForReset(ForgotPasswordViewModel model)
        {
            string contactColumn = model.MetodoConfirmacion == "correo" ? "correo" : "telefono";
            string? contactValue = model.MetodoConfirmacion == "correo" ? model.Correo : model.Telefono;

            if (string.IsNullOrWhiteSpace(contactValue))
                return null;

            using (SqlConnection conexion = new SqlConnection(GetConnectionString()))
            {
                conexion.Open();

                string query = $@"
                    SELECT Id_usuario, usuario
                    FROM usuario
                    WHERE usuario = @usuario
                    AND {contactColumn} = @contacto
                    AND LOWER(status) = 'activo'";

                using (SqlCommand cmd = new SqlCommand(query, conexion))
                {
                    cmd.Parameters.AddWithValue("@usuario", model.usuario);
                    cmd.Parameters.AddWithValue("@contacto", contactValue);

                    using (var reader = cmd.ExecuteReader())
                    {
                        if (!reader.Read())
                            return null;

                        return new PendingReset
                        {
                            IdUsuario = Convert.ToInt32(reader["Id_usuario"]),
                            Usuario = reader["usuario"].ToString() ?? string.Empty
                        };
                    }
                }
            }
        }

        private void UpdatePassword(int userId, string password)
        {
            using (SqlConnection conexion = new SqlConnection(GetConnectionString()))
            {
                conexion.Open();
                using (SqlCommand cmd = new SqlCommand("UPDATE usuario SET password = @password WHERE Id_usuario = @Id_usuario", conexion))
                {
                    cmd.Parameters.AddWithValue("@password", PasswordHashService.HashPassword(password));
                    cmd.Parameters.AddWithValue("@Id_usuario", userId);
                    cmd.ExecuteNonQuery();
                }
            }
        }

        private async Task SendDeliveryAsync(string method, string destination, string code, string? link)
        {
            if (method == "correo")
            {
                string body = $@"
                    <h2>Confirmacion de seguridad</h2>
                    <p>Usa este enlace para continuar:</p>
                    <p><a href=""{link}"">Finalizar proceso</a></p>
                    <p>Codigo alternativo: <strong>{code}</strong></p>
                    <p>Este enlace vence en 15 minutos.</p>";

                await _emailService.SendEmailAsync(destination, "Confirmacion de seguridad", body);
                TempData["DeliveryMessage"] = $"Enviamos la confirmacion a {destination}.";
                return;
            }

            throw new InvalidOperationException("WhatsApp estara disponible pronto. Por ahora usa confirmacion por correo.");
        }

        private static string GenerateCode()
        {
            return RandomNumberGenerator.GetInt32(100000, 999999).ToString();
        }

        private static string GenerateToken()
        {
            return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                .Replace("+", "-")
                .Replace("/", "_")
                .Replace("=", string.Empty);
        }

        private void SaveSession<T>(string key, T value)
        {
            HttpContext.Session.SetString(key, JsonSerializer.Serialize(value));
        }

        private T? GetSession<T>(string key)
        {
            string? value = HttpContext.Session.GetString(key);
            return string.IsNullOrWhiteSpace(value) ? default : JsonSerializer.Deserialize<T>(value);
        }

        private string GetConnectionString()
        {
            return _configuration.GetConnectionString("WebAppContext")
                ?? throw new InvalidOperationException("No se encontro la cadena de conexion WebAppContext.");
        }

        private class PendingRegistration
        {
            public string Nombre { get; set; } = string.Empty;
            public string Usuario { get; set; } = string.Empty;
            public string Rol { get; set; } = "cliente";
            public string Telefono { get; set; } = string.Empty;
            public string Correo { get; set; } = string.Empty;
            public string PasswordHash { get; set; } = string.Empty;
            public string MetodoConfirmacion { get; set; } = string.Empty;
            public string Codigo { get; set; } = string.Empty;
            public string Token { get; set; } = string.Empty;
            public DateTime ExpiresUtc { get; set; }
        }

        private class PendingReset
        {
            public int IdUsuario { get; set; }
            public string Usuario { get; set; } = string.Empty;
            public string MetodoConfirmacion { get; set; } = string.Empty;
            public string Contacto { get; set; } = string.Empty;
            public string Codigo { get; set; } = string.Empty;
            public string Token { get; set; } = string.Empty;
            public bool Verified { get; set; }
            public DateTime ExpiresUtc { get; set; }
        }
    }
}
