using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc;

namespace API.Firma.Models;

public sealed class ValidatePublicCertificateRequest
{
    [Required]
    [FromForm(Name = "certificado")]
    public IFormFile Certificado { get; init; } = null!;

    [FromForm(Name = "cadena")]
    public List<IFormFile>? Cadena { get; init; }
}
