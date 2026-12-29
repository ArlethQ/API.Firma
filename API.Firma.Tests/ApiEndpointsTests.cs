using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using API.Firma.Security;
using API.Firma.Services;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PdfSharp.Pdf;
using PdfSharp.Pdf.IO;

namespace API.Firma.Tests;

public sealed class ApiEndpointsTests : IDisposable
{
    private const string ApiKey = "12345678901234567890123456789012";
    private const string CertificatePassword = "Clave-segura-de-prueba";
    private readonly WebApplicationFactory<global::API.Firma.Program> factory;

    public ApiEndpointsTests()
    {
        factory = new WebApplicationFactory<global::API.Firma.Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Testing");
                builder.ConfigureLogging(logging => logging.ClearProviders());
                builder.ConfigureAppConfiguration((_, configuration) =>
                    configuration.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["ApiSecurity:ApiKey"] = ApiKey,
                        ["ApiSecurity:AllowedIpAddresses:0"] = "127.0.0.1",
                        ["ApiSecurity:AllowedIpAddresses:1"] = "::1",
                        ["QrSecurity:SigningKey"] = "Clave-QR-integracion-con-mas-de-32-caracteres",
                        ["QrSecurity:VerificationBaseUrl"] =
                            "https://localhost/api/verificaciones/qr"
                    }));
            });
    }

    [Fact]
    public async Task Stamp_WithoutApiKey_ReturnsUnauthorized()
    {
        using var client = CreateClient();
        using var content = new MultipartFormDataContent();

        using var response = await client.PostAsync(
            "/api/documentos/estampar",
            content);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Stamp_WithMultipleInvalidFields_ReturnsEveryValidationError()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = new MultipartFormDataContent
        {
            { new StringContent("-1"), "xMm" },
            { new StringContent("200"), "anchoMm" }
        };

        using var response = await client.PostAsync(
            "/api/documentos/estampar",
            content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            "application/problem+json",
            response.Content.Headers.ContentType?.MediaType);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync());
        var root = body.RootElement;
        var errors = root.GetProperty("errors");

        Assert.Equal("La solicitud contiene errores de validación.", root.GetProperty("title").GetString());
        Assert.Equal(5, root.GetProperty("errorCount").GetInt32());
        Assert.True(errors.TryGetProperty("pdf", out _));
        Assert.True(errors.TryGetProperty("certificado", out _));
        Assert.True(errors.TryGetProperty("clave", out _));
        Assert.True(errors.TryGetProperty("xMm", out _));
        Assert.True(errors.TryGetProperty("anchoMm", out _));

        var detail = root.GetProperty("detail").GetString();
        foreach (var field in new[] { "pdf", "certificado", "clave", "xMm", "anchoMm" })
        {
            Assert.Contains($"{field}:", detail);
        }
    }

    [Fact]
    public async Task Health_DoesNotRequireApiKey()
    {
        using var client = CreateClient();

        using var response = await client.GetAsync("/api/salud");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Stamp_WithUnexpectedFailure_ReturnsDiagnosticWithoutPrivateDetails(
        bool wrapped,
        bool overflow)
    {
        const string privateDetails = @"C:\privado\certificado.p12; clave=no-publicar";
        Exception cause = overflow
            ? new OverflowException(privateDetails)
            : new DllNotFoundException(privateDetails);
        Exception failure = wrapped
            ? new TypeInitializationException("SkiaSharp.SKSurface", cause)
            : cause;
        using var diagnosticFactory = factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<ILogger<PdfStampService>>(
                new FailingStampLogger(failure))));
        using var client = diagnosticFactory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = new Uri("https://localhost")
        });
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = CreateValidRequest();

        using var response = await client.PostAsync("/api/documentos/estampar", content);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var rawBody = await response.Content.ReadAsStringAsync();
        using var body = JsonDocument.Parse(rawBody);
        var problem = body.RootElement;
        Assert.True(problem.TryGetProperty("requestId", out var requestIdValue), rawBody);
        var requestId = requestIdValue.GetString();
        Assert.False(string.IsNullOrWhiteSpace(requestId));
        Assert.Equal(requestId, Assert.Single(response.Headers.GetValues("X-Request-ID")));
        Assert.Equal("STAMP_UNEXPECTED_ERROR", problem.GetProperty("diagnosticCode").GetString());
        // E-FACT reenvía detail; el diagnóstico debe ser visible sin consultar otros campos.
        var detail = problem.GetProperty("detail").GetString();
        Assert.Contains("STAMP_UNEXPECTED_ERROR", detail);
        Assert.Contains(failure.GetType().Name, detail);
        Assert.Contains(cause.GetType().Name, detail);
        Assert.Contains("API: PdfStampService.StampAsync@", detail);
        Assert.Contains($"{(Environment.Is64BitProcess ? 64 : 32)} bits", detail);
        Assert.True(detail!.Length <= 280, detail);
        Assert.DoesNotContain("<", detail);
        Assert.DoesNotContain(">", detail);
        Assert.Contains($"0x{cause.HResult:X8}", detail);
        Assert.Contains(requestId, detail);
        Assert.DoesNotContain(privateDetails, rawBody);
        Assert.DoesNotContain("no-publicar", rawBody);
        Assert.DoesNotContain("SkiaSharp.SKSurface", rawBody);
        Assert.DoesNotContain(CertificatePassword, rawBody);
        Assert.DoesNotContain("stackTrace", rawBody, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("xMm", "6968913839877914")]
    [InlineData("yMm", "2247834567890123")]
    [InlineData("anchoMm", "5030000000000000")]
    [InlineData("xMm", "-0.1")]
    [InlineData("yMm", "2000.1")]
    [InlineData("anchoMm", "39.9")]
    [InlineData("anchoMm", "160.1")]
    public async Task Stamp_WithOutOfRangeDecimal_ReturnsFieldValidationInsteadOfOverflow(
        string field,
        string value)
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = CreateValidRequest(
            xMm: field == "xMm" ? value : "100",
            yMm: field == "yMm" ? value : "224.78",
            anchoMm: field == "anchoMm" ? value : "100");

        using var response = await client.PostAsync("/api/documentos/estampar", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var rawBody = await response.Content.ReadAsStringAsync();
        using var body = JsonDocument.Parse(rawBody);
        Assert.True(body.RootElement.GetProperty("errors").TryGetProperty(field, out _), rawBody);
        Assert.DoesNotContain("STAMP_UNEXPECTED_ERROR", rawBody);
    }

    [Fact]
    public async Task Stamp_WithValidRequest_ReturnsStampedPdfAndHashes()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", $"  {ApiKey}  ");
        using var content = CreateValidRequest();

        using var response = await client.PostAsync(
            "/api/documentos/estampar",
            content);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/pdf", response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.Contains("X-Documento-Original-SHA256"));
        Assert.True(response.Headers.Contains("X-Documento-Salida-SHA256"));
        Assert.Equal("simple", Assert.Single(response.Headers.GetValues("X-Tipo-Sello")));

        var result = await response.Content.ReadAsByteArrayAsync();
        Assert.Equal("%PDF-"u8.ToArray(), result[..5]);

        using var stream = new MemoryStream(result);
        using var document = PdfReader.Open(stream, PdfDocumentOpenMode.Import);
        Assert.Single(document.Pages);
        var annotations = document.Pages[0].Elements.GetArray("/Annots")!.Elements;
        Assert.Single(annotations);
        var widget = annotations.GetDictionary(0)!;
        Assert.Equal("/Widget", widget.Elements.GetName("/Subtype"));
        Assert.True(widget.Elements.GetRectangle("/Rect").Width > 0);
    }

    [Fact]
    public async Task Stamp_WithPdfContentTypeOctetStream_AcceptsPdfByContent()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = CreateValidRequest(pdfContentType: "application/octet-stream");

        using var response = await client.PostAsync(
            "/api/documentos/estampar",
            content);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(1, true)]
    [InlineData(2, true)]
    public async Task Stamp_WithTwoPositions_StampsBothAndSignsOnce(int firstPage, bool advancedSeal)
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = CreateValidRequest(
            posiciones: CreateTwoPositions(firstPage),
            pdfBytes: CreatePdf(firstPage),
            advancedSeal: advancedSeal);

        using var response = await client.PostAsync(
            "/api/documentos/estampar",
            content);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(
            advancedSeal ? "avanzada" : "simple",
            Assert.Single(response.Headers.GetValues("X-Tipo-Sello")));
        var result = await response.Content.ReadAsByteArrayAsync();
        using var stream = new MemoryStream(result);
        using var document = PdfReader.Open(stream, PdfDocumentOpenMode.Import);
        var firstAnnotations = document.Pages[firstPage - 1].Elements.GetArray("/Annots")!.Elements;
        var secondAnnotations = document.Pages[0].Elements.GetArray("/Annots")!.Elements;
        Assert.Equal(firstPage == 1 ? 3 : 2, firstAnnotations.Count);
        Assert.Equal(firstPage == 1 ? 3 : 1, secondAnnotations.Count);

        var widget = firstAnnotations.GetDictionary(0)!;
        Assert.Equal("/Widget", widget.Elements.GetName("/Subtype"));
        var widgetRect = widget.Elements.GetRectangle("/Rect");
        Assert.Equal(0, widgetRect.Width);
        Assert.Equal(0, widgetRect.Height);

        var firstStamp = firstAnnotations.GetDictionary(1)!;
        var secondStamp = secondAnnotations.GetDictionary(secondAnnotations.Count - 1)!;
        Assert.Equal("/Stamp", firstStamp.Elements.GetName("/Subtype"));
        Assert.Equal("/Stamp", secondStamp.Elements.GetName("/Subtype"));
        var firstRect = firstStamp.Elements.GetRectangle("/Rect");
        var secondRect = secondStamp.Elements.GetRectangle("/Rect");
        Assert.Equal(20 * 72d / 25.4d, firstRect.X1, 3);
        Assert.Equal(110 * 72d / 25.4d, secondRect.X1, 3);
        Assert.Equal(50.3 * 72d / 25.4d, firstRect.Width, 3);
        Assert.Equal(50.3 * 72d / 25.4d * 0.39, firstRect.Height, 3);
        Assert.Equal(firstRect.Width, secondRect.Width, 3);
        Assert.Equal(firstRect.Height, secondRect.Height, 3);
        Assert.Equal(
            firstStamp.Elements.GetDictionary("/AP")!.Elements.GetReference("/N")!.ObjectNumber,
            secondStamp.Elements.GetDictionary("/AP")!.Elements.GetReference("/N")!.ObjectNumber);

        using var validationContent = CreateValidationRequest(result);
        using var validationResponse = await client.PostAsync(
            "/api/documentos/validar-firma",
            validationContent);
        Assert.Equal(HttpStatusCode.OK, validationResponse.StatusCode);
        using var body = JsonDocument.Parse(await validationResponse.Content.ReadAsStreamAsync());
        var signature = Assert.Single(body.RootElement.GetProperty("firmas").EnumerateArray());
        Assert.True(signature.GetProperty("integridadValida").GetBoolean());
        Assert.True(signature.GetProperty("cubreDocumentoCompleto").GetBoolean());
    }

    [Fact]
    public async Task Stamp_WithWrongCertificatePassword_ReturnsSafeDiagnostic()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = CreateValidRequest("clave-incorrecta");

        using var response = await client.PostAsync(
            "/api/documentos/estampar",
            content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync());
        Assert.Equal(
            "PFX_PASSWORD_REJECTED",
            body.RootElement.GetProperty("diagnosticCode").GetString());
        Assert.Matches(
            "^0x[0-9A-F]{8}$",
            body.RootElement.GetProperty("cryptographicErrorCode").GetString());
    }

    [Fact]
    public async Task ValidateSignature_WithUnsignedPdf_ReturnsInvalidResult()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var content = new MultipartFormDataContent();
        var pdf = new ByteArrayContent(CreatePdf());
        pdf.Headers.ContentType = new MediaTypeHeaderValue("application/pdf");
        content.Add(pdf, "pdf", "documento.pdf");

        using var response = await client.PostAsync(
            "/api/documentos/validar-firma",
            content);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync());
        Assert.False(body.RootElement.GetProperty("valido").GetBoolean());
        Assert.Equal(0, body.RootElement.GetProperty("cantidadFirmas").GetInt32());
    }

    [Fact]
    public async Task Stamp_WithValidP12_ReturnsPdfWithValidIntegrity()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var signContent = CreateValidRequest();

        using var signResponse = await client.PostAsync(
            "/api/documentos/estampar",
            signContent);

        Assert.Equal(HttpStatusCode.OK, signResponse.StatusCode);
        Assert.Equal(
            "application/pdf",
            signResponse.Content.Headers.ContentType?.MediaType);
        var signedPdf = await signResponse.Content.ReadAsByteArrayAsync();

        using var validationContent = CreateValidationRequest(signedPdf);

        using var validationResponse = await client.PostAsync(
            "/api/documentos/validar-firma",
            validationContent);

        Assert.Equal(HttpStatusCode.OK, validationResponse.StatusCode);
        using var body = JsonDocument.Parse(
            await validationResponse.Content.ReadAsStreamAsync());
        var signature = Assert.Single(
            body.RootElement.GetProperty("firmas").EnumerateArray());
        Assert.True(signature.GetProperty("integridadValida").GetBoolean());
        Assert.True(signature.GetProperty("cubreDocumentoCompleto").GetBoolean());
        Assert.Equal(
            "NO_VERIFICABLE",
            body.RootElement.GetProperty("estado").GetString());
        Assert.Contains(
            body.RootElement.GetProperty("errores").EnumerateArray(),
            issue => issue.GetProperty("codigo").GetString()
                == "CADENA_NO_CONFIABLE");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Stamp_WithPreviouslySignedPdf_PreservesPreviousSignature(bool addTwoStamps)
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);

        using var firstRequest = CreateValidRequest();
        using var firstResponse = await client.PostAsync(
            "/api/documentos/estampar",
            firstRequest);
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
        var firstSignedPdf = await firstResponse.Content.ReadAsByteArrayAsync();

        var positions = addTwoStamps ? CreateTwoPositions(1) : null;
        using var secondRequest = CreateValidRequest(posiciones: positions, pdfBytes: firstSignedPdf);
        using var secondResponse = await client.PostAsync(
            "/api/documentos/estampar",
            secondRequest);
        Assert.Equal(HttpStatusCode.OK, secondResponse.StatusCode);
        var secondSignedPdf = await secondResponse.Content.ReadAsByteArrayAsync();
        Assert.True(secondSignedPdf.AsSpan().StartsWith(firstSignedPdf));

        using var validationContent = CreateValidationRequest(secondSignedPdf);
        using var validationResponse = await client.PostAsync(
            "/api/documentos/validar-firma",
            validationContent);

        Assert.Equal(HttpStatusCode.OK, validationResponse.StatusCode);
        using var body = JsonDocument.Parse(await validationResponse.Content.ReadAsStreamAsync());
        Assert.Equal(2, body.RootElement.GetProperty("cantidadFirmas").GetInt32());
        Assert.All(
            body.RootElement.GetProperty("firmas").EnumerateArray(),
            signature => Assert.True(signature.GetProperty("integridadValida").GetBoolean()));
    }

    [Fact]
    public async Task Swagger_DocumentsSignatureValidationResponses()
    {
        using var developmentFactory = factory.WithWebHostBuilder(
            builder => builder.UseEnvironment("Development"));
        using var client = developmentFactory.CreateClient();

        using var response = await client.GetAsync("/swagger/v1/swagger.json");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var swagger = JsonDocument.Parse(await response.Content.ReadAsStreamAsync());
        var operation = swagger.RootElement
            .GetProperty("paths")
            .GetProperty("/api/documentos/validar-firma")
            .GetProperty("post");
        Assert.Contains("OCSP/CRL", operation.GetProperty("description").GetString());
        var responses = operation.GetProperty("responses");
        foreach (var status in new[] { "200", "400", "401", "403", "413", "429" })
        {
            Assert.True(responses.TryGetProperty(status, out _), $"Falta documentar HTTP {status}.");
        }
    }

    [Fact]
    public async Task VerifyQr_DoesNotRequireApiKeyAndRejectsAlteredToken()
    {
        using var data = JsonDocument.Parse("""{"NombreTitular":"PRUEBA"}""");
        var tokenService = new QrTokenService(Options.Create(new QrSecurityOptions
        {
            SigningKey = "Clave-QR-integracion-con-mas-de-32-caracteres",
            VerificationBaseUrl = "https://localhost/api/verificaciones/qr"
        }));
        var verificationUrl = tokenService.CreateVerificationUrl(
            data.RootElement,
            new string('A', 64),
            DateTimeOffset.UtcNow);
        using var client = CreateClient();

        using var validResponse = await client.GetAsync(new Uri(verificationUrl).PathAndQuery);
        using var invalidResponse = await client.GetAsync("/api/verificaciones/qr?token=alterado");

        Assert.Equal(HttpStatusCode.OK, validResponse.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, invalidResponse.StatusCode);
    }

    [Theory]
    [InlineData(-30, -1, "CERTIFICADO_VENCIDO")]
    [InlineData(1, 30, "CERTIFICADO_AUN_NO_VIGENTE")]
    [InlineData(-1, 30, "CADENA_NO_CONFIABLE")]
    public async Task PublicCertificate_UsesSharedValidation(int from, int until, string code)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Prueba", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(from), DateTimeOffset.UtcNow.AddDays(until));
        using var content = new MultipartFormDataContent();
        content.Add(new ByteArrayContent(cert.Export(X509ContentType.Cert)), "certificado", "prueba.cer");
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var response = await client.PostAsync("/api/documentos/validar-certificado", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStreamAsync());
        Assert.False(json.RootElement.GetProperty("valido").GetBoolean());
        Assert.Equal(code, json.RootElement.GetProperty("codigo").GetString());
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.True(response.Headers.Contains("X-Request-ID"));
        Assert.True(json.RootElement.TryGetProperty("validoHasta", out _));
    }

    [Fact]
    public async Task PublicCertificate_RejectsPfxEvenWhenAuthenticated()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Prueba", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var content = new MultipartFormDataContent();
        content.Add(new ByteArrayContent(cert.Export(X509ContentType.Pfx, CertificatePassword)), "certificado", "prueba.pfx");
        using var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-API-Key", ApiKey);
        using var response = await client.PostAsync("/api/documentos/validar-certificado", content);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PublicCertificate_RequiresApiKey()
    {
        using var content = new MultipartFormDataContent();
        content.Add(new ByteArrayContent([1, 2, 3]), "certificado", "prueba.cer");
        using var client = CreateClient();
        using var response = await client.PostAsync("/api/documentos/validar-certificado", content);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData(true, true, false, true, "CERTIFICADO_VALIDO")]
    [InlineData(true, false, true, false, "CERTIFICADO_REVOCADO")]
    [InlineData(true, false, false, false, "REVOCACION_NO_COMPROBADA")]
    [InlineData(false, false, false, false, "CADENA_NO_CONFIABLE")]
    [InlineData(true, false, false, true, "CADENA_NO_CONFIABLE")]
    public void PublicCertificate_ClassifiesChainFailClosed(bool trusted, bool online, bool revoked, bool revocation, string code)
    {
        Assert.Equal(code, PdfSignatureValidationService.ClassifyCertificateChain(trusted, online, revoked, revocation));
    }

    public void Dispose() => factory.Dispose();

    private sealed class FailingStampLogger(Exception failure) : ILogger<PdfStampService>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) => throw failure;
    }

    private HttpClient CreateClient() =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            BaseAddress = new Uri("https://localhost")
        });

    private static string CreateTwoPositions(int firstPage) =>
        JsonSerializer.Serialize(new[]
        {
            new { pagina = firstPage, xMm = 20, yMm = 30, anchoMm = 40 },
            new { pagina = 1, xMm = 110, yMm = 160, anchoMm = 40 }
        });

    private static MultipartFormDataContent CreateValidRequest(
        string password = CertificatePassword,
        string? posiciones = null,
        string pdfContentType = "application/pdf",
        byte[]? pdfBytes = null,
        bool advancedSeal = false,
        string xMm = "100",
        string yMm = "224.78",
        string anchoMm = "100")
    {
        var content = new MultipartFormDataContent();
        var pdf = new ByteArrayContent(pdfBytes ?? CreatePdf());
        pdf.Headers.ContentType = new MediaTypeHeaderValue(pdfContentType);
        var certificate = new ByteArrayContent(CreateP12());
        certificate.Headers.ContentType =
            new MediaTypeHeaderValue("application/x-pkcs12");

        content.Add(pdf, "pdf", "documento.pdf");
        content.Add(certificate, "certificado", "certificado.p12");
        content.Add(new StringContent(password), "clave");
        if (advancedSeal)
            content.Add(new StringContent("true"), "selloAvanzado");
        content.Add(new StringContent("1"), "pagina");
        content.Add(new StringContent(xMm), "xMm");
        content.Add(new StringContent(yMm), "yMm");
        content.Add(new StringContent(anchoMm), "anchoMm");
        if (posiciones is not null)
            content.Add(new StringContent(posiciones), "posiciones");
        return content;
    }

    private static MultipartFormDataContent CreateValidationRequest(byte[] pdf)
    {
        var content = new MultipartFormDataContent();
        var pdfContent = new ByteArrayContent(pdf);
        pdfContent.Headers.ContentType = new MediaTypeHeaderValue("application/pdf");
        content.Add(pdfContent, "pdf", "documento-firmado.pdf");
        return content;
    }

    private static byte[] CreatePdf(int pageCount = 1)
    {
        using var document = new PdfDocument();
        for (var page = 0; page < pageCount; page++)
            document.AddPage();

        using var stream = new MemoryStream();
        document.Save(stream, false);
        return stream.ToArray();
    }

    private static byte[] CreateP12()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=FIRMANTE DE INTEGRACION",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature,
                critical: true));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        return certificate.Export(
            X509ContentType.Pkcs12,
            CertificatePassword);
    }

}
