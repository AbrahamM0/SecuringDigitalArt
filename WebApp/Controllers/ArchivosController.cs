using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Data.SqlClient;
using System.Data;
using System.Security.Claims;
using System.Security.Cryptography;
using WebApp.Models;
using WebApp.Services;

namespace WebApp.Controllers
{
    /// <summary>
    /// Reglas del problema "Securing Digital Art":
    ///  - contrato : lo sube el artista; va para el cliente y el abogado. Deben firmarlo cliente Y artista.
    ///               El abogado solo lo recibe/resguarda (no firma) y solo puede abrirlo cuando ya esta firmado por ambos.
    ///  - foto     : la sube el cliente solo para el artista (y la firma el cliente).
    ///  - pintura  : la sube el artista solo para el cliente (y la firma el artista).
    /// </summary>
    [Authorize]
    public class ArchivosController : Controller
    {
        private readonly IConfiguration _configuration;
        private readonly CriptoClient _cripto;

        public ArchivosController(IConfiguration configuration, CriptoClient cripto)
        {
            _configuration = configuration;
            _cripto = cripto;
        }

        // Datos del usuario en sesion (los pone tu LoginController en los claims)
        private int UserId => int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        private string UserName => (User.FindFirstValue("Usuario") ?? string.Empty).Trim().ToLowerInvariant();

        private SqlConnection Conectar() => new SqlConnection(
            _configuration.GetConnectionString("WebAppContext")
            ?? throw new InvalidOperationException("No se encontro la cadena de conexion WebAppContext."));

        // ---------------- reglas por rol ----------------
        private static string[] TiposPorRol(string rol) => rol switch
        {
            "cliente" => new[] { "foto" },
            "artista" => new[] { "contrato", "pintura" },
            _ => Array.Empty<string>()                      // el abogado solo recibe
        };

        private static string RolContraparte(string rol) => rol == "cliente" ? "artista" : "cliente";

        private static bool PuedeFirmarArchivo(string rol, string tipo, bool esPropietario) =>
        rol != "abogado" && (tipo == "contrato" || esPropietario);

        /// <summary>Firmas que todavia faltan para que el archivo se considere completo.</summary>
        private static List<string> PendientesDe(ArchivoItem a)
        {
            IEnumerable<string> requeridos = a.Tipo == "contrato"
                ? a.Destinatarios.Where(d => a.Roles.TryGetValue(d, out var r) && (r == "cliente" || r == "artista"))
                : new[] { a.Propietario };
            return requeridos.Except(a.Firmantes, StringComparer.OrdinalIgnoreCase).ToList();
        }

        // =================== LISTA ===================
        public async Task<IActionResult> Index()
        {
            await using var con = Conectar();
            await con.OpenAsync();
            ViewBag.Rol = await RolActualAsync(con);
            return View(await ListarAsync(con, UserId, null));
        }

        // =================== SUBIR (cifrar + firmar) ===================
        public async Task<IActionResult> Subir()
        {
            var vm = new SubirArchivoViewModel();
            await LlenarFormularioAsync(vm);
            return View(vm);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [RequestSizeLimit(60_000_000)]
        [RequestFormLimits(MultipartBodyLengthLimit = 60_000_000)]
        public async Task<IActionResult> PrepararSubida(SubirArchivoViewModel vm)
        {
            var (contraparte, abogado, todos) = await ValidarSubidaAsync(vm);
            if (!ModelState.IsValid)
                return BadRequest(new { mensaje = ModelState.Values.SelectMany(v => v.Errors).First().ErrorMessage });
            if (vm.Archivo == null || vm.Archivo.Length == 0)
                return BadRequest(new { mensaje = "Selecciona un archivo no vacío." });

            try
            {
                foreach (var destinatario in todos)
                    await _cripto.AsegurarLlavesAsync(destinatario);

                await using var ms = new MemoryStream();
                await vm.Archivo.CopyToAsync(ms);
                string nombre = Path.GetFileName(vm.Archivo.FileName);
                byte[] contenedor = await _cripto.CifrarAsync(ms.ToArray(), nombre, todos);
                return Ok(new
                {
                    contenedor = Convert.ToBase64String(contenedor),
                    nombre,
                    tipo = vm.Tipo,
                    contraparte,
                    abogado
                });
            }
            catch (CriptoException ex) { return BadRequest(new { mensaje = ex.Message }); }
            catch (HttpRequestException)
            {
                return StatusCode(503, new { mensaje = "No se pudo conectar con el servicio criptográfico Java." });
            }
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [RequestSizeLimit(120_000_000)]
        [RequestFormLimits(MultipartBodyLengthLimit = 120_000_000)]
        public async Task<IActionResult> GuardarSubida(GuardarArchivoRequest request)
        {
            var (_, _, todos) = await ResolverDestinosAsync(request.Tipo, request.Contraparte, request.Abogado);
            if (!ModelState.IsValid)
                return BadRequest(new { mensaje = ModelState.Values.SelectMany(v => v.Errors).First().ErrorMessage });

            byte[] contenedor;
            byte[] firma;
            try
            {
                contenedor = Convert.FromBase64String(request.Contenedor!);
                firma = Convert.FromBase64String(request.Firma!);
            }
            catch (FormatException)
            {
                return BadRequest(new { mensaje = "El contenedor o la firma tienen formato inválido." });
            }

            if (contenedor.Length == 0 || contenedor.Length > 60_000_000)
                return BadRequest(new { mensaje = "El archivo cifrado está vacío o supera el límite permitido." });
            if (string.IsNullOrWhiteSpace(request.Nombre) || Path.GetFileName(request.Nombre).Length > 255)
                return BadRequest(new { mensaje = "El nombre del archivo está vacío o supera los 255 caracteres." });
            if (!await VerificarFirmaUsuarioAsync(contenedor, firma, UserName))
                return BadRequest(new { mensaje = "La firma no corresponde a tu llave pública registrada. No se guardó el archivo." });

            string nombre = Path.GetFileName(request.Nombre!);

            await using var con = Conectar();
            await con.OpenAsync();
            await using var tx = (SqlTransaction)await con.BeginTransactionAsync();

            int idArchivo;
            await using (var cmd = new SqlCommand(@"
                INSERT INTO Archivo (Tipo, Nombre, Id_propietario, Contenedor)
                OUTPUT INSERTED.Id_archivo
                VALUES (@tipo, @nombre, @prop, @cont)", con, tx))
            {
                cmd.Parameters.Add("@tipo", SqlDbType.VarChar, 20).Value = request.Tipo!;
                cmd.Parameters.Add("@nombre", SqlDbType.NVarChar, 255).Value = nombre;
                cmd.Parameters.Add("@prop", SqlDbType.Int).Value = UserId;
                cmd.Parameters.Add("@cont", SqlDbType.VarBinary, -1).Value = contenedor;
                idArchivo = (int)(await cmd.ExecuteScalarAsync())!;
            }

            await using (var cmd = new SqlCommand(@"
                INSERT INTO ArchivoDestinatario (Id_archivo, Id_usuario)
                SELECT @id, Id_usuario FROM usuario
                WHERE LOWER(usuario) IN (SELECT value FROM STRING_SPLIT(@lista, ','))",
                con, tx))
            {
                cmd.Parameters.Add("@id", SqlDbType.Int).Value = idArchivo;
                cmd.Parameters.Add("@lista", SqlDbType.NVarChar, -1).Value = string.Join(",", todos);
                await cmd.ExecuteNonQueryAsync();
            }

            await GuardarFirmaAsync(con, tx, idArchivo, UserId, firma);
            await tx.CommitAsync();
            return Ok(new { url = Url.Action(nameof(Detalle), new { id = idArchivo }) });
        }

        // =================== DETALLE ===================
        public async Task<IActionResult> Detalle(int id)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            var item = (await ListarAsync(con, UserId, id)).FirstOrDefault();
            if (item == null) return NotFound();   // no existe o no eres participante (no revelamos cual)

            string rol = await RolActualAsync(con);
            ViewBag.Rol = rol;
            bool esProp = string.Equals(item.Propietario, UserName, StringComparison.OrdinalIgnoreCase);
            bool yaFirme = item.Firmantes.Contains(UserName, StringComparer.OrdinalIgnoreCase);

            return View(new DetalleArchivoViewModel
            {
                Archivo = item,
                UsuarioActual = UserName,
                Rol = rol,
                EsPropietario = esProp,
                PuedeFirmar = !yaFirme && PuedeFirmarArchivo(rol, item.Tipo, esProp),
                PuedeAbrir = item.Destinatarios.Contains(UserName, StringComparer.OrdinalIgnoreCase),
                Pendientes = PendientesDe(item),
                FirmasRequeridas = item.Requeridos.Count
            });
        }

        // =================== FIRMAR ===================
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Firmar(int id, [FromForm] string? firma)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            var item = (await ListarAsync(con, UserId, id)).FirstOrDefault();
            if (item == null) return NotFound();

            string rol = await RolActualAsync(con);
            bool esProp = string.Equals(item.Propietario, UserName, StringComparison.OrdinalIgnoreCase);

            if (item.Firmantes.Contains(UserName, StringComparer.OrdinalIgnoreCase))
            {
                TempData["Error"] = "Ya firmaste este archivo.";
                return RedirectToAction(nameof(Detalle), new { id });
            }
            if (!PuedeFirmarArchivo(rol, item.Tipo, esProp))
            {
            TempData["Error"] = rol == "abogado"
    ? "El abogado solo resguarda el contrato; no lo firma."
    : "Esta " + (item.Tipo == "foto" ? "foto" : "pintura") + " solo la firma quien la sube.";
                return RedirectToAction(nameof(Detalle), new { id });
            }

            byte[] firmaBytes;
            try { firmaBytes = Convert.FromBase64String(firma ?? string.Empty); }
            catch (FormatException)
            {
                TempData["Error"] = "La firma enviada no tiene un formato válido.";
                return RedirectToAction(nameof(Detalle), new { id });
            }

            byte[] contenedor = await LeerContenedorAsync(con, id);
            if (!await VerificarFirmaUsuarioAsync(contenedor, firmaBytes, UserName))
            {
                TempData["Seguridad"] = "La firma no corresponde a la llave pública registrada. No se guardó.";
                return RedirectToAction(nameof(Detalle), new { id });
            }

            await GuardarFirmaAsync(con, null, id, UserId, firmaBytes);
            TempData["Ok"] = "Firma registrada y validada.";
            return RedirectToAction(nameof(Detalle), new { id });
        }

        [HttpGet]
        public async Task<IActionResult> Paquete(int id)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            var item = (await ListarAsync(con, UserId, id)).FirstOrDefault();
            if (item == null) return NotFound();

            string rol = await RolActualAsync(con);
            var pendientes = PendientesDe(item);
            if (rol == "abogado" && pendientes.Count > 0)
                return Conflict(new { mensaje = $"El contrato aún no está firmado por: {string.Join(", ", pendientes)}." });

            var firmas = new List<object>();
            bool faltaLlavePublica = false;
            await using (var cmd = new SqlCommand(@"
                SELECT LOWER(u.usuario), f.Firma, l.PubFirma
                FROM ArchivoFirma f
                JOIN usuario u ON u.Id_usuario = f.Id_usuario
                LEFT JOIN LlaveUsuario l ON LOWER(l.Usuario) = LOWER(u.usuario)
                WHERE f.Id_archivo = @id", con))
            {
                cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;
                await using var rd = await cmd.ExecuteReaderAsync();
                while (await rd.ReadAsync())
                {
                    if (rd.IsDBNull(2))
                    {
                        faltaLlavePublica = true;
                        continue;
                    }

                    firmas.Add(new
                    {
                        usuario = rd.GetString(0),
                        firma = Convert.ToBase64String((byte[])rd[1]),
                        llavePublica = Convert.ToBase64String((byte[])rd[2])
                    });
                }
            }

            if (faltaLlavePublica)
                return Conflict(new { mensaje = "No se encontró la llave pública de uno o más firmantes." });
            if (firmas.Count == 0)
                return Conflict(new { mensaje = "El archivo no tiene firmas para verificar." });

            byte[] contenedor = await LeerContenedorAsync(con, id);
            return Ok(new { contenedor = Convert.ToBase64String(contenedor), firmas });
        }

        // =================== Auxiliares ===================
        private async Task<(string? Contraparte, string? Abogado, List<string> Destinatarios)> ValidarSubidaAsync(
            SubirArchivoViewModel vm)
        {
            return await ResolverDestinosAsync(vm.Tipo, vm.Contraparte, vm.Abogado);
        }

        private async Task<(string? Contraparte, string? Abogado, List<string> Destinatarios)> ResolverDestinosAsync(
            string? tipo, string? contraparteIngresada, string? abogadoIngresado)
        {
            var vm = new SubirArchivoViewModel { Tipo = tipo };
            await LlenarFormularioAsync(vm);

            if (tipo == null || !vm.TiposPermitidos.Contains(tipo))
                ModelState.AddModelError(nameof(vm.Tipo), "Tu rol no puede subir ese tipo de archivo");

            string? contraparte = vm.Contrapartes
                .FirstOrDefault(u => string.Equals(u.Usuario, contraparteIngresada?.Trim(), StringComparison.OrdinalIgnoreCase))
                ?.Usuario.ToLowerInvariant();
            if (contraparte == null)
                ModelState.AddModelError(nameof(vm.Contraparte), $"Elige un {vm.EtiquetaContraparte.ToLower()} válido");

            string? abogado = null;
            if (tipo == "contrato")
            {
                abogado = vm.Abogados
                    .FirstOrDefault(u => string.Equals(u.Usuario, abogadoIngresado?.Trim(), StringComparison.OrdinalIgnoreCase))
                    ?.Usuario.ToLowerInvariant();
                if (abogado == null)
                    ModelState.AddModelError(nameof(vm.Abogado), "Elige el abogado que resguardará el contrato");
            }

            var destinatarios = new List<string> { UserName };
            if (contraparte != null) destinatarios.Add(contraparte);
            if (abogado != null) destinatarios.Add(abogado);
            return (contraparte, abogado, destinatarios);
        }

        private async Task<bool> VerificarFirmaUsuarioAsync(byte[] contenedor, byte[] firma, string usuario)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            await using var cmd = new SqlCommand(
                "SELECT PubFirma FROM LlaveUsuario WHERE Usuario = @usuario", con);
            cmd.Parameters.Add("@usuario", SqlDbType.VarChar, 50).Value = usuario;
            var value = await cmd.ExecuteScalarAsync();
            return value is byte[] llavePublica && VerificarFirma(contenedor, firma, llavePublica);
        }

        private static bool VerificarFirma(byte[] contenedor, byte[] firma, byte[] llavePublica)
        {
            try
            {
                using RSA rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(llavePublica, out int bytesRead);
                return bytesRead == llavePublica.Length
                    && rsa.KeySize >= 2048
                    && rsa.VerifyData(
                        contenedor,
                        firma,
                        HashAlgorithmName.SHA256,
                        RSASignaturePadding.Pss);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        private async Task<string> RolActualAsync(SqlConnection con)
        {
            await using var cmd = new SqlCommand("SELECT rol FROM usuario WHERE Id_usuario = @id", con);
            cmd.Parameters.Add("@id", SqlDbType.Int).Value = UserId;
            return ((await cmd.ExecuteScalarAsync()) as string ?? "cliente").Trim().ToLowerInvariant();
        }

        private async Task LlenarFormularioAsync(SubirArchivoViewModel vm)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            vm.Rol = await RolActualAsync(con);
            ViewBag.Rol = vm.Rol;
            vm.TiposPermitidos = TiposPorRol(vm.Rol).ToList();
            if (vm.TiposPermitidos.Count > 0)
            {
                vm.Contrapartes = await UsuariosPorRolAsync(con, RolContraparte(vm.Rol));
                vm.Abogados = await UsuariosPorRolAsync(con, "abogado");
            }
        }

        private async Task<List<UsuarioOpcion>> UsuariosPorRolAsync(SqlConnection con, string rol)
        {
            var lista = new List<UsuarioOpcion>();
            await using var cmd = new SqlCommand(@"
                SELECT usuario, nombre FROM usuario
                WHERE LOWER(status) = 'activo' AND rol = @rol AND Id_usuario <> @uid ORDER BY nombre", con);
            cmd.Parameters.Add("@rol", SqlDbType.VarChar, 10).Value = rol;
            cmd.Parameters.Add("@uid", SqlDbType.Int).Value = UserId;
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                lista.Add(new UsuarioOpcion { Usuario = rd.GetString(0), Nombre = rd.GetString(1) });
            return lista;
        }

        private static async Task<byte[]> LeerContenedorAsync(SqlConnection con, int id)
        {
            await using var cmd = new SqlCommand("SELECT Contenedor FROM Archivo WHERE Id_archivo = @id", con);
            cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;
            return (byte[])(await cmd.ExecuteScalarAsync())!;
        }

        private static async Task GuardarFirmaAsync(SqlConnection con, SqlTransaction? tx, int idArchivo, int idUsuario, byte[] firma)
        {
            await using var cmd = new SqlCommand(
                "INSERT INTO ArchivoFirma (Id_archivo, Id_usuario, Firma) VALUES (@a, @u, @f)", con, tx);
            cmd.Parameters.Add("@a", SqlDbType.Int).Value = idArchivo;
            cmd.Parameters.Add("@u", SqlDbType.Int).Value = idUsuario;
            cmd.Parameters.Add("@f", SqlDbType.VarBinary, -1).Value = firma;
            await cmd.ExecuteNonQueryAsync();
        }

        /// <summary>Archivos donde el usuario es participante (propietario o destinatario). Nunca trae el contenido.</summary>
        private static async Task<List<ArchivoItem>> ListarAsync(SqlConnection con, int userId, int? archivoId)
        {
            const string sql = @"
                SELECT a.Id_archivo, a.Tipo, a.Nombre, a.FechaCreacion, u.usuario AS Propietario,
                    (SELECT STRING_AGG(ud.usuario + ':' + ud.rol, ',') FROM ArchivoDestinatario d
                        JOIN usuario ud ON ud.Id_usuario = d.Id_usuario WHERE d.Id_archivo = a.Id_archivo) AS Destinatarios,
                    (SELECT STRING_AGG(uf.usuario, ',') FROM ArchivoFirma f
                        JOIN usuario uf ON uf.Id_usuario = f.Id_usuario WHERE f.Id_archivo = a.Id_archivo) AS Firmantes
                FROM Archivo a
                JOIN usuario u ON u.Id_usuario = a.Id_propietario
                WHERE EXISTS (SELECT 1 FROM ArchivoDestinatario x WHERE x.Id_archivo = a.Id_archivo AND x.Id_usuario = @uid)
                  AND (@aid IS NULL OR a.Id_archivo = @aid)
                ORDER BY a.FechaCreacion DESC";

            var lista = new List<ArchivoItem>();
            await using var cmd = new SqlCommand(sql, con);
            cmd.Parameters.Add("@uid", SqlDbType.Int).Value = userId;
            cmd.Parameters.Add("@aid", SqlDbType.Int).Value = (object?)archivoId ?? DBNull.Value;
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
            {
                var item = new ArchivoItem
                {
                    Id = rd.GetInt32(0),
                    Tipo = rd.GetString(1),
                    Nombre = rd.GetString(2),
                    Fecha = rd.GetDateTime(3).ToLocalTime(),
                    Propietario = rd.GetString(4),
                    Firmantes = Dividir(rd.IsDBNull(6) ? null : rd.GetString(6))
                };
                foreach (var par in Dividir(rd.IsDBNull(5) ? null : rd.GetString(5)))
                {
                    var p = par.Split(':', 2);
                    item.Destinatarios.Add(p[0]);
                    item.Roles[p[0]] = p.Length > 1 ? p[1] : "";
                }
                lista.Add(item);
            }
            return lista;
        }

        private static List<string> Dividir(string? s) =>
            string.IsNullOrEmpty(s) ? new List<string>() : s.Split(',').ToList();
    }
}
