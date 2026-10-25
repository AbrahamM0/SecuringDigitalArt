using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Data.SqlClient;
using System.Data;
using System.Security.Claims;
using WebApp.Models;
using WebApp.Services;

namespace WebApp.Controllers
{
    /// <summary>
    /// Reglas del problema "Securing Digital Art":
    ///  - contrato : lo sube cliente o artista; va para la contraparte y el abogado. Deben firmarlo cliente Y artista.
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
            "cliente" => new[] { "contrato", "foto" },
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
        public async Task<IActionResult> Subir(SubirArchivoViewModel vm)
        {
            await LlenarFormularioAsync(vm);

            if (vm.Tipo == null || !vm.TiposPermitidos.Contains(vm.Tipo))
                ModelState.AddModelError(nameof(vm.Tipo), "Tu rol no puede subir ese tipo de archivo");

            // La contraparte y el abogado deben ser usuarios reales con el rol correcto (no confiamos en el formulario)
            string? contraparte = vm.Contrapartes
                .FirstOrDefault(u => string.Equals(u.Usuario, vm.Contraparte?.Trim(), StringComparison.OrdinalIgnoreCase))?.Usuario.ToLowerInvariant();
            if (contraparte == null)
                ModelState.AddModelError(nameof(vm.Contraparte), $"Elige un {vm.EtiquetaContraparte.ToLower()} valido");

            string? abogado = null;
            if (vm.Tipo == "contrato")
            {
                abogado = vm.Abogados
                    .FirstOrDefault(u => string.Equals(u.Usuario, vm.Abogado?.Trim(), StringComparison.OrdinalIgnoreCase))?.Usuario.ToLowerInvariant();
                if (abogado == null)
                    ModelState.AddModelError(nameof(vm.Abogado), "Elige el abogado que resguardara el contrato");
            }

            if (!ModelState.IsValid) return View(vm);

            byte[] plano;
            using (var ms = new MemoryStream())
            {
                await vm.Archivo!.CopyToAsync(ms);
                plano = ms.ToArray();
            }
            if (plano.Length == 0)
            {
                ModelState.AddModelError(nameof(vm.Archivo), "El archivo esta vacio");
                return View(vm);
            }

            // Quienes podran abrirlo: yo + contraparte (+ abogado en contratos)
            var todos = new List<string> { UserName, contraparte! };
            if (abogado != null) todos.Add(abogado);

            try
            {
                foreach (var id in todos) await _cripto.AsegurarLlavesAsync(id);

                string nombre = Path.GetFileName(vm.Archivo!.FileName);
                byte[] contenedor = await _cripto.CifrarAsync(plano, nombre, todos);
                byte[] firma = await _cripto.FirmarAsync(contenedor, UserName);   // siempre se firma al subir

                await using var con = Conectar();
                await con.OpenAsync();
                await using var tx = (SqlTransaction)await con.BeginTransactionAsync();

                int idArchivo;
                await using (var cmd = new SqlCommand(@"
                    INSERT INTO Archivo (Tipo, Nombre, Id_propietario, Contenedor)
                    OUTPUT INSERTED.Id_archivo
                    VALUES (@tipo, @nombre, @prop, @cont)", con, tx))
                {
                    cmd.Parameters.Add("@tipo", SqlDbType.VarChar, 20).Value = vm.Tipo;
                    cmd.Parameters.Add("@nombre", SqlDbType.NVarChar, 255).Value = nombre;
                    cmd.Parameters.Add("@prop", SqlDbType.Int).Value = UserId;
                    cmd.Parameters.Add("@cont", SqlDbType.VarBinary, -1).Value = contenedor;
                    idArchivo = (int)(await cmd.ExecuteScalarAsync())!;
                }

                await using (var cmd = new SqlCommand(@"
                    INSERT INTO ArchivoDestinatario (Id_archivo, Id_usuario)
                    SELECT @id, Id_usuario FROM usuario WHERE LOWER(usuario) IN (SELECT value FROM STRING_SPLIT(@lista, ','))",
                    con, tx))
                {
                    cmd.Parameters.Add("@id", SqlDbType.Int).Value = idArchivo;
                    cmd.Parameters.Add("@lista", SqlDbType.NVarChar, -1).Value = string.Join(",", todos);
                    await cmd.ExecuteNonQueryAsync();
                }

                await GuardarFirmaAsync(con, tx, idArchivo, UserId, firma);
                await tx.CommitAsync();

                TempData["Ok"] = vm.Tipo == "contrato"
                    ? "Contrato cifrado y firmado por ti. Falta la firma de la contraparte."
                    : "Archivo cifrado y firmado correctamente.";
                return RedirectToAction(nameof(Detalle), new { id = idArchivo });
            }
            catch (CriptoException ex)
            {
                ModelState.AddModelError(string.Empty, ex.Message);
                return View(vm);
            }
            catch (HttpRequestException)
            {
                ModelState.AddModelError(string.Empty, "No se pudo conectar con el servicio criptografico (Java). Verifica que este encendido.");
                return View(vm);
            }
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
        public async Task<IActionResult> Firmar(int id)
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

            try
            {
                byte[] contenedor = await LeerContenedorAsync(con, id);
                byte[] firma = await _cripto.FirmarAsync(contenedor, UserName);
                await GuardarFirmaAsync(con, null, id, UserId, firma);
                TempData["Ok"] = "Firma registrada.";
            }
            catch (CriptoException ex) { TempData["Error"] = ex.Message; }
            catch (HttpRequestException) { TempData["Error"] = "No se pudo conectar con el servicio criptografico."; }

            return RedirectToAction(nameof(Detalle), new { id });
        }

        // =================== VERIFICAR (sin descargar) ===================
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Verificar(int id)
        {
            var r = await AbrirAsync(id);
            if (r.Error != null) return RedirectToAction(nameof(Detalle), new { id });

            TempData["Ok"] = $"Verificacion exitosa: integridad correcta y firmas VALIDAS de {string.Join(", ", r.Firmantes)}.";
            return RedirectToAction(nameof(Detalle), new { id });
        }

        // =================== DESCARGAR (verifica y descifra) ===================
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Descargar(int id)
        {
            var r = await AbrirAsync(id);
            if (r.Error != null) return RedirectToAction(nameof(Detalle), new { id });

            if (!new FileExtensionContentTypeProvider().TryGetContentType(r.Nombre!, out var tipo))
                tipo = "application/octet-stream";
            return File(r.Contenido!, tipo, r.Nombre);
        }

        // =================== DEMO: simular ataque (como la opcion 5 de Prueba.java) ===================
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Alterar(int id)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            var item = (await ListarAsync(con, UserId, id)).FirstOrDefault();
            if (item == null) return NotFound();
            if (!string.Equals(item.Propietario, UserName, StringComparison.OrdinalIgnoreCase)) return StatusCode(403);

            byte[] b = await LeerContenedorAsync(con, id);
            b[b.Length / 2] ^= 1;
            await using var cmd = new SqlCommand("UPDATE Archivo SET Contenedor = @c WHERE Id_archivo = @id", con);
            cmd.Parameters.Add("@c", SqlDbType.VarBinary, -1).Value = b;
            cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;
            await cmd.ExecuteNonQueryAsync();

            TempData["Error"] = "Se altero 1 bit del archivo cifrado. Ahora pulsa Verificar y veras que se detecta.";
            return RedirectToAction(nameof(Detalle), new { id });
        }

        // =================== Auxiliares ===================
        private record Apertura(string? Error, string? Nombre, byte[]? Contenido, List<string> Firmantes);

        /// <summary>Verifica todas las firmas guardadas y descifra para el usuario actual. Deja el mensaje en TempData si falla.</summary>
        private async Task<Apertura> AbrirAsync(int id)
        {
            await using var con = Conectar();
            await con.OpenAsync();
            var item = (await ListarAsync(con, UserId, id)).FirstOrDefault();
            if (item == null) return new Apertura("No existe", null, null, new());

            // El abogado solo recibe contratos ya firmados por ambas partes
            string rol = await RolActualAsync(con);
            var pendientes = PendientesDe(item);
            if (rol == "abogado" && pendientes.Count > 0)
            {
                TempData["Error"] = $"El contrato aun no esta firmado por: {string.Join(", ", pendientes)}.";
                return new Apertura("pendiente", null, null, new());
            }

            var firmas = new Dictionary<string, byte[]>();
            await using (var cmd = new SqlCommand(@"
                SELECT LOWER(u.usuario), f.Firma
                FROM ArchivoFirma f JOIN usuario u ON u.Id_usuario = f.Id_usuario
                WHERE f.Id_archivo = @id", con))
            {
                cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;
                await using var rd = await cmd.ExecuteReaderAsync();
                while (await rd.ReadAsync()) firmas[rd.GetString(0)] = (byte[])rd[1];
            }

            if (firmas.Count == 0)
            {
                TempData["Error"] = "El archivo no tiene firmas: no se puede comprobar su autenticidad.";
                return new Apertura("sin firmas", null, null, new());
            }

            try
            {
                byte[] contenedor = await LeerContenedorAsync(con, id);
                var (nombre, contenido) = await _cripto.DescifrarAsync(contenedor, UserName, firmas);
                return new Apertura(null, nombre, contenido, firmas.Keys.ToList());
            }
            catch (CriptoException ex)
            {
                TempData[ex.EsSeguridad ? "Seguridad" : "Error"] = ex.Message;
                return new Apertura(ex.Message, null, null, new());
            }
            catch (HttpRequestException)
            {
                TempData["Error"] = "No se pudo conectar con el servicio criptografico.";
                return new Apertura("conexion", null, null, new());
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
