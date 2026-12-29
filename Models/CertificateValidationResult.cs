namespace API.Firma.Models;

public sealed record CertificateValidationResult(bool Valido, string Codigo, DateTime ValidoHasta);
