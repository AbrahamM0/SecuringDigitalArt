using System.Net;
using System.Net.Mail;

namespace WebApp.Services
{
    public class EmailService
    {
        private readonly IConfiguration _configuration;

        public EmailService(IConfiguration configuration)
        {
            _configuration = configuration;
        }

        public async Task SendEmailAsync(string to, string subject, string body)
        {
            string host = GetRequiredValue("Smtp:Host");
            int port = int.Parse(GetRequiredValue("Smtp:Port"));
            string username = GetRequiredValue("Smtp:Username");
            string password = _configuration["Smtp:Password"]
                ?? Environment.GetEnvironmentVariable("BREVO_SMTP_PASSWORD")
                ?? throw new InvalidOperationException("Configura Smtp:Password o la variable BREVO_SMTP_PASSWORD.");
            string senderEmail = GetRequiredValue("Smtp:SenderEmail");
            string senderName = _configuration["Smtp:SenderName"] ?? "Login";

            using (var message = new MailMessage())
            {
                message.From = new MailAddress(senderEmail, senderName);
                message.To.Add(to);
                message.Subject = subject;
                message.Body = body;
                message.IsBodyHtml = true;

                using (var client = new SmtpClient(host, port))
                {
                    client.EnableSsl = true;
                    client.Credentials = new NetworkCredential(username, password);
                    await client.SendMailAsync(message);
                }
            }
        }

        private string GetRequiredValue(string key)
        {
            return _configuration[key]
                ?? throw new InvalidOperationException($"Falta configurar {key}.");
        }
    }
}
