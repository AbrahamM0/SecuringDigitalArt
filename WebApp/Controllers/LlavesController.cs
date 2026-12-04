using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Data;
using System.Security.Cryptography;
using System.Security.Claims;

namespace WebApp.Controllers
{
    [Authorize]
    [Route("llaves")]
    public class LlavesController : Controller
    {
        private readonly IConfiguration _configuration;

        public LlavesController(IConfiguration configuration)
        {
            _configuration = configuration;
        }

        [HttpGet("estado")]
        public async Task<IActionResult> Estado()
        {
            string usuario = UsuarioActual();
            if (string.IsNullOrEmpty(usuario))
                return Unauthorized();

            await using var con = Conectar();
            await con.OpenAsync();
            await using var cmd = new SqlCommand(
                "SELECT PubFirma, PubCifrado FROM LlaveUsuario WHERE Usuario = @usuario", con);
            cmd.Parameters.Add("@usuario", SqlDbType.VarChar, 50).Value = usuario;
            await using var rd = await cmd.ExecuteReaderAsync();
            if (!await rd.ReadAsync())
                return Ok(new { existe = false });

            return Ok(new
            {
                existe = true,
                firma = Convert.ToBase64String((byte[])rd["PubFirma"]),
                cifrado = Convert.ToBase64String((byte[])rd["PubCifrado"])
            });
        }

        [HttpPost("publicas")]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> RegistrarPublicas([FromBody] LlavesPublicasRequest? request)
        {
            string usuario = UsuarioActual();
            if (string.IsNullOrEmpty(usuario))
                return Unauthorized();

            if (request == null || string.IsNullOrWhiteSpace(request.Firma) || string.IsNullOrWhiteSpace(request.Cifrado))
                return BadRequest(new { mensaje = "Debes enviar las dos llaves publicas." });

            try
            {
                byte[] pubFirma = Convert.FromBase64String(request.Firma);
                byte[] pubCifrado = Convert.FromBase64String(request.Cifrado);
                ValidarLlavePublica(pubFirma);
                ValidarLlavePublica(pubCifrado);

                await using var con = Conectar();
                await con.OpenAsync();
                await using var tx = (SqlTransaction)await con.BeginTransactionAsync(IsolationLevel.Serializable);

                byte[]? firmaExistente = null;
                byte[]? cifradoExistente = null;
                await using (var cmd = new SqlCommand(
                    "SELECT PubFirma, PubCifrado FROM LlaveUsuario WITH (UPDLOCK, HOLDLOCK) WHERE Usuario = @usuario",
                    con, tx))
                {
                    cmd.Parameters.Add("@usuario", SqlDbType.VarChar, 50).Value = usuario;
                    await using var rd = await cmd.ExecuteReaderAsync();
                    if (await rd.ReadAsync())
                    {
                        firmaExistente = (byte[])rd["PubFirma"];
                        cifradoExistente = (byte[])rd["PubCifrado"];
                    }
                }

                if (firmaExistente != null && cifradoExistente != null)
                {
                    if (!CryptographicOperations.FixedTimeEquals(firmaExistente, pubFirma)
                        || !CryptographicOperations.FixedTimeEquals(cifradoExistente, pubCifrado))
                    {
                        await tx.RollbackAsync();
                        return Conflict(new { mensaje = "Ya hay llaves publicas registradas y no coinciden. No se reemplazaron." });
                    }
                }
                else
                {
                    await using var cmd = new SqlCommand(
                        "INSERT INTO LlaveUsuario (Usuario, PubFirma, PubCifrado) VALUES (@usuario, @firma, @cifrado)",
                        con, tx);
                    cmd.Parameters.Add("@usuario", SqlDbType.VarChar, 50).Value = usuario;
                    cmd.Parameters.Add("@firma", SqlDbType.VarBinary, -1).Value = pubFirma;
                    cmd.Parameters.Add("@cifrado", SqlDbType.VarBinary, -1).Value = pubCifrado;
                    await cmd.ExecuteNonQueryAsync();
                }

                await tx.CommitAsync();
                return Ok(new { registrado = true });
            }
            catch (FormatException)
            {
                return BadRequest(new { mensaje = "Las llaves publicas no tienen formato Base64 valido." });
            }
            catch (CryptographicException)
            {
                return BadRequest(new { mensaje = "Una llave publica no es RSA valida de al menos 2048 bits." });
            }
        }

        private string UsuarioActual() =>
            (User.FindFirstValue("Usuario") ?? string.Empty).Trim().ToLowerInvariant();

        private SqlConnection Conectar() => new(
            _configuration.GetConnectionString("WebAppContext")
            ?? throw new InvalidOperationException("No se encontro WebAppContext."));

        private static void ValidarLlavePublica(byte[] datos)
        {
            if (datos.Length > 16_384)
                throw new CryptographicException();

            using RSA rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(datos, out int bytesRead);
            if (bytesRead != datos.Length || rsa.KeySize < 2048)
                throw new CryptographicException();
        }

        public sealed class LlavesPublicasRequest
        {
            public string? Firma { get; set; }
            public string? Cifrado { get; set; }
        }
    }
}
