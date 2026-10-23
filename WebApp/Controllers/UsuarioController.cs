using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Data;
using WebApp.Models;
using System.Text;
using System.Text.RegularExpressions;


namespace WebApp.Controllers
{
	public class UsuarioController : Controller
	{
		private readonly ILogger<UsuarioController> _logger;
		private readonly IConfiguration _configuration;

		public UsuarioController(ILogger<UsuarioController> logger, IConfiguration configuration)
		{
			_logger = logger;
			_configuration = configuration;
		}

		public IActionResult Index(string idUsuario)
		{
			List<Usuario> lista = new List<Usuario>();
			string connectionString = _configuration["ConnectionStrings:WebAppContext"];

			using (SqlConnection conexion = new SqlConnection(connectionString))
			{
				conexion.Open();

				SqlCommand cmd = new SqlCommand();
				cmd.Connection = conexion;
				cmd.CommandText = "SELECT * FROM Usuario";
				cmd.CommandType = System.Data.CommandType.Text;

				using (SqlDataReader reader = cmd.ExecuteReader())
				{
					while (reader.Read())
					{
						Usuario registro = new Usuario
						{
							Id_usuario = Convert.ToInt32(reader["Id_usuario"]),
							Nombre = reader["Nombre"].ToString(),
							usuario = reader["usuario"].ToString(),
							password = reader["password"].ToString(),
							status = reader["status"].ToString()
						};

						lista.Add(registro);
					}
				}
			}

			return View(lista);
		}
	}
}