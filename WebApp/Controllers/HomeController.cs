using System.Diagnostics;
using System.Data;
using System.Security.Claims;
using Microsoft.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
using WebApp.Models;

namespace WebApp.Controllers;

public class HomeController : Controller
{
    private readonly IConfiguration _configuration;

    public HomeController(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public async Task<IActionResult> Index()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            var userIdClaim = User.FindFirstValue(ClaimTypes.NameIdentifier)
                ?? throw new InvalidOperationException("No se encontró el identificador del usuario autenticado.");
            if (!int.TryParse(userIdClaim, out var userId))
                throw new InvalidOperationException("El identificador del usuario autenticado no es válido.");

            var connectionString = _configuration.GetConnectionString("WebAppContext")
                ?? throw new InvalidOperationException("No se encontró la cadena de conexión WebAppContext.");
            await using var connection = new SqlConnection(connectionString);
            await connection.OpenAsync();

            await using var command = new SqlCommand(
                "SELECT rol FROM usuario WHERE Id_usuario = @id", connection);
            command.Parameters.Add("@id", SqlDbType.Int).Value = userId;
            ViewBag.Rol = ((await command.ExecuteScalarAsync()) as string ?? "cliente")
                .Trim()
                .ToLowerInvariant();
        }

        return View();
    }

    public IActionResult Privacy()
    {
        return View();
    }

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
    }
}
