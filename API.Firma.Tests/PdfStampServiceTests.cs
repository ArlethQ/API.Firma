using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using API.Firma.Models;
using API.Firma.Security;
using API.Firma.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using PdfSharp.Pdf;
using PdfSharp.Pdf.IO;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Tokens;
using UglyToad.PdfPig.Writer;
using ParsedPdf = UglyToad.PdfPig.PdfDocument;

namespace API.Firma.Tests;

public sealed class PdfStampServiceTests
{
    private const string CertificatePassword = "Clave-segura-de-prueba";

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    [InlineData(false, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, true)]
    public async Task StampAsync_PreservesPreviousSignaturesAndFields(bool useIndirectForm, bool useIndirectFields, bool multiplePlacements = false)
    {
        using var source = new PdfDocument();
        var page = source.AddPage();
        // External signers may store page annotations in an indirect array.
        // Exercise that independently from direct/indirect AcroForm fields.
        if (useIndirectFields)
        {
            var annotations = new PdfArray(source);
            source.Internals.AddObject(annotations);
            page.Elements["/Annots"] = annotations.Reference!;
        }
        var form = new PdfDictionary(source);
        var fields = new PdfArray(source);
        if (useIndirectFields)
            source.Internals.AddObject(fields);
        form.Elements["/Fields"] = useIndirectFields ? fields.Reference! : fields;
        if (useIndirectForm)
        {
            source.Internals.AddObject(form);
            source.Internals.Catalog.Elements["/AcroForm"] = form.Reference!;
            // A later dictionary must never be mistaken for the indirect AcroForm.
            var other = new PdfDictionary(source);
            other.Elements["/Fields"] = new PdfArray(source);
            source.Internals.Catalog.Elements["/Other"] = other;
        }
        else
        {
            source.Internals.Catalog.Elements["/AcroForm"] = form;
        }
        using var input = new MemoryStream();
        source.Save(input, false);
        var previous = input.ToArray();
        for (var count = 1; count <= 3; count++)
        {
            var result = await CreateService().StampAsync(CreateRequest(previous,
                positions: multiplePlacements
                    ? "[{\"pagina\":1,\"xMm\":10,\"yMm\":10,\"anchoMm\":100},{\"pagina\":1,\"xMm\":10,\"yMm\":80,\"anchoMm\":100}]"
                    : null), CancellationToken.None);
            Assert.True(result.Pdf.AsSpan(0, previous.Length).SequenceEqual(previous));
            using var output = new MemoryStream(result.Pdf);
            using var document = PdfReader.Open(output, PdfDocumentOpenMode.Import);
            var signedForm = document.Internals.Catalog.Elements.GetDictionary("/AcroForm")!;
            Assert.Equal(count, signedForm.Elements.GetArray("/Fields")!.Elements.Count);
            var annotations = document.Pages[0].Elements.GetArray("/Annots")!;
            Assert.Equal(count * (multiplePlacements ? 3 : 1), annotations.Elements.Count);
            var visibleAnnotations = annotations.Elements.OfType<PdfSharp.Pdf.Advanced.PdfReference>()
                .Select(reference => Assert.IsAssignableFrom<PdfDictionary>(reference.Value))
                .Where(annotation => annotation.Elements.ContainsKey("/AP"));
            Assert.Equal(count * (multiplePlacements ? 2 : 1), visibleAnnotations.Count());
            Assert.All(visibleAnnotations, annotation =>
                Assert.NotNull(annotation.Elements.GetDictionary("/AP")!.Elements.GetDictionary("/N")));
            var validator = new PdfSignatureValidationService(
                NullLogger<PdfSignatureValidationService>.Instance,
                new UanatacaTrustStore(NullLogger<UanatacaTrustStore>.Instance));
            var validation = await validator.ValidateAsync(
                CreateFormFile(result.Pdf, "pdf", "firmado.pdf", "application/pdf"), CancellationToken.None);
            Assert.Equal(count, validation.Firmas.Count);
            Assert.All(validation.Firmas, signature => Assert.True(signature.IntegridadValida));
            previous = result.Pdf;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StampAsync_PreservesFieldsAndAppearancesFromHybridRevision(bool multiplePlacements)
    {
        var service = CreateService();
        var first = await service.StampAsync(CreateRequest(CreatePdf()), CancellationToken.None);
        var hybrid = AddHybridRevision(first.Pdf);
        var result = await service.StampAsync(CreateRequest(hybrid, positions: multiplePlacements
            ? "[{\"pagina\":1,\"xMm\":10,\"yMm\":55,\"anchoMm\":100},{\"pagina\":1,\"xMm\":10,\"yMm\":100,\"anchoMm\":100}]"
            : null), CancellationToken.None);
        Assert.True(result.Pdf.AsSpan().StartsWith(hybrid));

        using var updated = ParsedPdf.Open(result.Pdf);
        var formReference = Assert.IsType<IndirectReferenceToken>(updated.Structure.Catalog.CatalogDictionary.Data["AcroForm"]);
        var form = Assert.IsType<DictionaryToken>(updated.Structure.GetObject(formReference.Data).Data);
        var fields = Assert.IsType<ArrayToken>(form.Data["Fields"]);
        var annotations = Assert.IsType<ArrayToken>(updated.GetPage(1).Dictionary.Data["Annots"]);
        Assert.Equal(3, fields.Data.Count);
        Assert.Equal(multiplePlacements ? 5 : 3, annotations.Data.Count);
        Assert.Equal(fields.Data.Take(2).ToArray(), annotations.Data.Take(2).ToArray());
        var widget = Assert.IsType<IndirectReferenceToken>(fields.Data[1]);
        var widgetBody = Assert.IsType<DictionaryToken>(updated.Structure.GetObject(widget.Data).Data);
        Assert.Equal("FirmaExterna", Assert.IsType<StringToken>(widgetBody.Data["T"]).Data);
        Assert.Contains("AP", widgetBody.Data.Keys);
        Assert.Contains("AP", Assert.IsType<DictionaryToken>(updated.Structure.GetObject(
            Assert.IsType<IndirectReferenceToken>(annotations.Data[0]).Data).Data).Data.Keys);

        using var trustStore = new UanatacaTrustStore(NullLogger<UanatacaTrustStore>.Instance);
        var verifier = new PdfSignatureValidationService(NullLogger<PdfSignatureValidationService>.Instance, trustStore);
        var validation = await verifier.ValidateAsync(
            CreateFormFile(result.Pdf, "pdf", "hibrido.pdf", "application/pdf"), CancellationToken.None);
        Assert.Equal(2, validation.Firmas.Count);
        Assert.All(validation.Firmas, signature => Assert.True(signature.IntegridadValida));
    }

    private static byte[] AddHybridRevision(byte[] signed)
    {
        using var document = ParsedPdf.Open(signed);
        var root = document.Structure.Trailer.Root;
        var page = document.Structure.CrossReferenceTable.ObjectOffsets.Keys.Single(id =>
            document.Structure.GetObject(id).Data is DictionaryToken dictionary &&
            dictionary.Data.TryGetValue("Type", out var type) && NameToken.Page.Equals(type));
        var pageDictionary = document.GetPage(1).Dictionary;
        var existing = Assert.IsType<IndirectReferenceToken>(Assert.IsType<ArrayToken>(pageDictionary.Data["Annots"]).Data[0]);
        var widget = Assert.IsType<DictionaryToken>(document.Structure.GetObject(existing.Data).Data);
        var number = checked((int)document.Structure.Trailer.Size);
        var formNumber = number++;
        var widgetNumber = number++;
        var streamNumber = number++;
        var xrefNumber = number++;
        var fields = new ArrayToken([existing, new IndirectReferenceToken(new IndirectReference(widgetNumber, 0))]);
        var writer = new TokenWriter();
        using var compressedBody = new MemoryStream();
        var indexes = new StringBuilder();
        void AddObject(long id, IToken body)
        {
            indexes.Append(CultureInfo.InvariantCulture, $"{id} {compressedBody.Length} ");
            writer.WriteToken(body, compressedBody);
            compressedBody.WriteByte((byte)'\n');
        }
        AddObject(page.ObjectNumber, pageDictionary.With("Annots", fields));
        AddObject(formNumber, new DictionaryToken(new Dictionary<NameToken, IToken>()).With("Fields", fields));
        AddObject(widgetNumber, widget.Without("V").With("T", new StringToken("FirmaExterna")));

        // This writer emits an unfiltered object stream. The current page and
        // form are reachable only through the hybrid trailer's /XRefStm.
        using var output = new MemoryStream();
        output.Write(signed);
        void Text(string value) => output.Write(Encoding.ASCII.GetBytes(value));
        Text("\n");
        var catalogOffset = output.Position;
        Text($"{root.ObjectNumber} {root.Generation} obj\n");
        writer.WriteToken(document.Structure.Catalog.CatalogDictionary.With("AcroForm",
            new IndirectReferenceToken(new IndirectReference(formNumber, 0))), output);
        Text("\nendobj\n");
        var streamOffset = output.Position;
        Text($"{streamNumber} 0 obj\n<< /Type /ObjStm /N 3 /First {indexes.Length} /Length {indexes.Length + compressedBody.Length} >>\nstream\n");
        Text(indexes.ToString());
        compressedBody.WriteTo(output);
        Text("\nendstream\nendobj\n");
        var xrefStreamOffset = output.Position;
        Text($"{xrefNumber} 0 obj\n<< /Type /XRef /Size {number} /W [1 4 1] /Index [{page.ObjectNumber} 1 {formNumber} 2] /Length 18 >>\nstream\n");
        for (byte index = 0; index < 3; index++)
            output.Write([2, (byte)(streamNumber >> 24), (byte)(streamNumber >> 16), (byte)(streamNumber >> 8), (byte)streamNumber, index]);
        Text("\nendstream\nendobj\n");
        var xrefOffset = output.Position;
        var previous = Regex.Matches(Encoding.Latin1.GetString(signed), @"startxref\s+(\d+)")[^1].Groups[1].Value;
        Text($"xref\n{root.ObjectNumber} 1\n{catalogOffset:D10} {root.Generation:D5} n \n{streamNumber} 2\n");
        Text($"{streamOffset:D10} 00000 n \n{xrefStreamOffset:D10} 00000 n \n");
        Text($"trailer\n<< /Size {number} /Root {root.ObjectNumber} {root.Generation} R /Prev {previous} /XRefStm {xrefStreamOffset} >>\nstartxref\n{xrefOffset}\n%%EOF\n");
        return output.ToArray();
    }

    [Fact]
    public async Task StampAsync_StampsAndSignsInOneFlow()
    {
        var request = CreateRequest(CreatePdf());

        var result = await CreateService().StampAsync(request, CancellationToken.None);

        Assert.NotEmpty(result.Pdf);
        Assert.Equal("%PDF-"u8.ToArray(), result.Pdf[..5]);
        Assert.NotEqual(result.OriginalSha256, result.OutputSha256);

        using var output = new MemoryStream(result.Pdf);
        using var document = PdfReader.Open(output, PdfDocumentOpenMode.Import);
        Assert.Single(document.Pages);

        var validationService = new PdfSignatureValidationService(
            NullLogger<PdfSignatureValidationService>.Instance,
            new UanatacaTrustStore(
                NullLogger<UanatacaTrustStore>.Instance));
        var validation = await validationService.ValidateAsync(
            CreateFormFile(
                result.Pdf,
                "pdf",
                "documento-firmado-estampado.pdf",
                "application/pdf"),
            CancellationToken.None);
        Assert.True(validation.DocumentoCompletoCubierto);
        Assert.True(Assert.Single(validation.Firmas).IntegridadValida);
    }

    [Fact]
    public async Task StampAsync_AcceptsPdfWithUtf8Bom()
    {
        var pdfWithBom = new byte[] { 0xEF, 0xBB, 0xBF }
            .Concat(CreatePdf())
            .ToArray();

        var result = await CreateService().StampAsync(
            CreateRequest(pdfWithBom),
            CancellationToken.None);

        Assert.Equal("%PDF-"u8.ToArray(), result.Pdf[..5]);
    }

    [Fact]
    public async Task StampAsync_RejectsWrongCertificatePassword()
    {
        var exception = await Assert.ThrowsAsync<StampValidationException>(
            () => CreateService().StampAsync(
                CreateRequest(CreatePdf(), password: "clave-incorrecta"),
                CancellationToken.None));

        Assert.Equal("certificado", exception.Field);
        Assert.Equal("PFX_PASSWORD_REJECTED", exception.DiagnosticCode);
        Assert.Matches("^0x[0-9A-F]{8}$", exception.CryptographicErrorCode);
    }

    [Fact]
    public void RequiresMachineKeySetRetry_OnlyAcceptsFileNotFoundError()
    {
        Assert.True(PdfStampService.RequiresMachineKeySetRetry(
            unchecked((int)0x80070002)));
        Assert.False(PdfStampService.RequiresMachineKeySetRetry(
            unchecked((int)0x80070056)));
    }

    [Fact]
    public async Task StampAsync_RejectsNonPkcs12ContentWithSpecificMessage()
    {
        var request = CreateRequest(
            CreatePdf(),
            certificate: "contenido-base64"u8.ToArray());

        var exception = await Assert.ThrowsAsync<StampValidationException>(
            () => CreateService().StampAsync(request, CancellationToken.None));

        Assert.Equal("certificado", exception.Field);
        Assert.Contains("archivo binario original", exception.Message);
        Assert.Equal("PFX_FORMAT_INVALID", exception.DiagnosticCode);
    }

    [Fact]
    public async Task StampAsync_RejectsEmptyCertificate()
    {
        var exception = await Assert.ThrowsAsync<StampValidationException>(
            () => CreateService().StampAsync(
                CreateRequest(CreatePdf(), certificate: []),
                CancellationToken.None));

        Assert.Equal("certificado", exception.Field);
        Assert.Contains("Debe enviar", exception.Message);
    }

    [Fact]
    public async Task StampAsync_RejectsPkcs12WithoutPrivateKey()
    {
        var exception = await Assert.ThrowsAsync<StampValidationException>(
            () => CreateService().StampAsync(
                CreateRequest(CreatePdf(), certificate: CreateP12(includePrivateKey: false)),
                CancellationToken.None));

        Assert.Equal("certificado", exception.Field);
        Assert.Contains("clave privada", exception.Message);
    }

    [Fact]
    public async Task StampAsync_DoesNotUseClientFileNameAsServerPath()
    {
        var request = CreateRequest(
            CreatePdf(),
            fileName: "../../ruta/inexistente/certificado.p12");

        var result = await CreateService().StampAsync(
            request,
            CancellationToken.None);

        Assert.NotEmpty(result.Pdf);
    }

    [Fact]
    public async Task StampAsync_LeavesNoTemporaryCertificateFile()
    {
        var clientSuppliedPath = Path.Combine(
            Path.GetTempPath(),
            $"api-firma-test-{Guid.NewGuid():N}.p12");

        try
        {
            var result = await CreateService().StampAsync(
                CreateRequest(CreatePdf(), fileName: clientSuppliedPath),
                CancellationToken.None);

            Assert.NotEmpty(result.Pdf);
            Assert.False(File.Exists(clientSuppliedPath));
        }
        finally
        {
            if (File.Exists(clientSuppliedPath))
            {
                File.Delete(clientSuppliedPath);
            }
        }
    }

    [Fact]
    public async Task StampAsync_HandlesTwoConcurrentRequestsInMemory()
    {
        var p12 = CreateP12();

        var results = await Task.WhenAll(
            Enumerable.Range(0, 2).Select(_ =>
                CreateService().StampAsync(
                    CreateRequest(CreatePdf(), certificate: p12),
                    CancellationToken.None)));

        Assert.All(results, result => Assert.NotEmpty(result.Pdf));
    }

    [Fact]
    public async Task StampAsync_LogsReceivedCertificateLengthAndSha256()
    {
        var p12 = CreateP12();
        var logger = new RecordingLogger<PdfStampService>();

        await CreateService(logger).StampAsync(
            CreateRequest(CreatePdf(), certificate: p12),
            CancellationToken.None);

        var expectedHash = Convert.ToHexString(SHA256.HashData(p12));
        Assert.Contains(
            logger.Messages,
            message => message.Contains(expectedHash, StringComparison.Ordinal)
                && message.Contains($"longitud {p12.Length} bytes", StringComparison.Ordinal)
                && message.Contains("almacenamiento memory", StringComparison.Ordinal));
    }

    [Fact]
    public async Task StampAsync_IncludesCertificatesBundledInPkcs12()
    {
        var p12 = CreateP12WithChain();

        var result = await CreateService().StampAsync(
            CreateRequest(CreatePdf(), certificate: p12),
            CancellationToken.None);

        var text = Encoding.Latin1.GetString(result.Pdf);
        var contents = Regex.Match(
            text,
            @"/Contents\s*<([\da-fA-F\s]+)>",
            RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(2));
        Assert.True(contents.Success);
        var cmsBytes = Convert.FromHexString(
            Regex.Replace(contents.Groups[1].Value, @"\s", string.Empty));
        var cms = new SignedCms();
        cms.Decode(cmsBytes);

        Assert.Equal(3, cms.Certificates.Count);
        Assert.Contains(
            cms.Certificates.Cast<X509Certificate2>(),
            certificate => certificate.Subject.Contains(
                "INTERMEDIA DE PRUEBA",
                StringComparison.Ordinal));
    }

    [Fact]
    public void QrToken_RoundTripReturnsAuthenticJsonData()
    {
        using var document = JsonDocument.Parse(
            """{"EsValida":true,"NombreTitular":"ANA","DiasRestantes":141}""");
        var service = CreateQrTokenService();
        var url = service.CreateVerificationUrl(
            document.RootElement,
            new string('A', 64),
            DateTimeOffset.UtcNow);
        var token = QueryHelpers.ParseQuery(new Uri(url).Query)["token"].ToString();

        var result = service.Verify(token);

        Assert.True(result.Valido);
        Assert.Equal(
            """{"EsValida":true,"NombreTitular":"ANA","DiasRestantes":141}""",
            JsonSerializer.Serialize(result.Datos));
    }

    [Fact]
    public void QrToken_RejectsAlteredSignature()
    {
        using var document = JsonDocument.Parse("""{"EsValida":true}""");
        var service = CreateQrTokenService();
        var url = service.CreateVerificationUrl(
            document.RootElement,
            new string('A', 64),
            DateTimeOffset.UtcNow);
        var token = QueryHelpers.ParseQuery(new Uri(url).Query)["token"].ToString();
        var altered = token[..^1] + (token[^1] == 'A' ? "B" : "A");

        var exception = Assert.Throws<StampValidationException>(() => service.Verify(altered));

        Assert.Equal("token", exception.Field);
    }

    [Theory]
    [InlineData("")]
    [InlineData("v1")]
    [InlineData("v1...")]
    [InlineData("v2.YQ.c2lnbmF0dXJl")]
    [InlineData("v1.***.***")]
    public void QrToken_RejectsMalformedTokensWithoutUnhandledErrors(string token)
    {
        var service = CreateQrTokenService();

        var exception = Assert.Throws<StampValidationException>(() => service.Verify(token));

        Assert.Equal("token", exception.Field);
    }

    private static PdfStampService CreateService(
        ILogger<PdfStampService>? logger = null) =>
        new(logger ?? NullLogger<PdfStampService>.Instance, CreateQrTokenService());

    private static QrTokenService CreateQrTokenService() =>
        new(Options.Create(new QrSecurityOptions
        {
            SigningKey = "Clave-de-prueba-QR-con-mas-de-32-caracteres",
            VerificationBaseUrl = "https://firma.test/api/verificaciones/qr"
        }));

    private static StampPdfRequest CreateRequest(
        byte[] pdf,
        string password = CertificatePassword,
        byte[]? certificate = null,
        string fileName = "certificado.p12",
        string? positions = null)
    {
        var stream = new MemoryStream(pdf);
        var file = new FormFile(stream, 0, stream.Length, "pdf", "documento.pdf")
        {
            Headers = new HeaderDictionary(),
            ContentType = "application/pdf"
        };

        return new StampPdfRequest
        {
            Pdf = file,
            Certificado = CreateFormFile(
                certificate ?? CreateP12(),
                "certificado",
                fileName,
                "application/x-pkcs12"),
            Clave = password,
            Posiciones = positions,
            Razon = "Prueba integrada",
            Pagina = 1,
            XMm = 10,
            YMm = 10,
            AnchoMm = 100
        };
    }

    private static byte[] CreateP12(bool includePrivateKey = true)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=FIRMANTE DE PRUEBA",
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
        using var certificateToExport = includePrivateKey
            ? null
            : X509CertificateLoader.LoadCertificate(
                certificate.Export(X509ContentType.Cert));
        return (certificateToExport ?? certificate).Export(
            X509ContentType.Pkcs12,
            CertificatePassword);
    }

    private static byte[] CreateP12WithChain()
    {
        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest(
            "CN=RAIZ DE PRUEBA",
            rootKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 1, true));
        rootRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using var root = rootRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-2),
            DateTimeOffset.UtcNow.AddDays(60));

        using var intermediateKey = RSA.Create(2048);
        var intermediateRequest = new CertificateRequest(
            "CN=INTERMEDIA DE PRUEBA",
            intermediateKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        intermediateRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true));
        intermediateRequest.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        using var intermediatePublic = intermediateRequest.Create(
            root,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(45),
            RandomNumberGenerator.GetBytes(16));
        using var intermediate = intermediatePublic.CopyWithPrivateKey(intermediateKey);

        using var signerKey = RSA.Create(2048);
        var signerRequest = new CertificateRequest(
            "CN=FIRMANTE CON CADENA",
            signerKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        signerRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, true));
        signerRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var signerPublic = signerRequest.Create(
            intermediate,
            DateTimeOffset.UtcNow.AddHours(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            RandomNumberGenerator.GetBytes(16));
        using var signer = signerPublic.CopyWithPrivateKey(signerKey);

        var collection = new X509Certificate2Collection
        {
            signer,
            intermediate,
            root
        };
        return collection.Export(X509ContentType.Pkcs12, CertificatePassword)!;
    }

    private static byte[] CreatePdf()
    {
        using var document = new PdfDocument();
        document.AddPage();
        using var stream = new MemoryStream();
        document.Save(stream, false);
        return stream.ToArray();
    }

    private static IFormFile CreateFormFile(
        byte[] bytes,
        string fieldName,
        string fileName,
        string contentType)
    {
        var stream = new MemoryStream(bytes);
        return new FormFile(stream, 0, stream.Length, fieldName, fileName)
        {
            Headers = new HeaderDictionary(),
            ContentType = contentType
        };
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));
    }

}
