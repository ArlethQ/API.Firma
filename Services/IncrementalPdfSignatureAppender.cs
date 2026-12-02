using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using API.Firma.Models;
using System.IO.Compression;
using SkiaSharp;

namespace API.Firma.Services;

internal static class IncrementalPdfSignatureAppender
{
    private const int ByteRangeDigits = 12;
    private const int MinimumReservedSignatureBytes = 16 * 1024;
    private const int TimestampedReservedSignatureBytes = 64 * 1024;
    private const double StampHeightRatio = 0.39;
    private const int PrintReadOnlyLockedAnnotationFlags = 4 | 64 | 128;
    private static readonly Oid Sha256Oid = new("2.16.840.1.101.3.4.2.1");

    public static async Task<byte[]> AppendAsync(
        byte[] originalPdf,
        X509Certificate2 signingCertificate,
        X509Certificate2Collection certificates,
        byte[] stampPng,
        IReadOnlyList<StampPlacement> placements,
        string? reason,
        string? location,
        Rfc3161TimestampService? timestampService,
        CancellationToken cancellationToken,
        IncrementalPdfStructure structure)
    {
        var nextObjectNumber = structure.FirstFreeNumber;
        var signatureNumber = nextObjectNumber++;
        var fieldNumber = nextObjectNumber++;
        var imageNumber = nextObjectNumber++;
        var appearanceNumber = nextObjectNumber++;
        var updates = new List<PdfObjectUpdate>();
        var stampWidth = placements[0].AnchoMm * 72d / 25.4d;
        var image = CreateImageObject(stampPng);
        var appearance = CreateAppearanceObject(
            imageNumber,
            stampWidth,
            stampWidth * StampHeightRatio);

        structure.AddSignatureField(fieldNumber);

        var fieldName = "API.Firma-" + DateTime.UtcNow.ToString(
            "yyyyMMddHHmmssfff",
            CultureInfo.InvariantCulture);
        var signatureField = $"/Subtype /Widget /FT /Sig /T ({EscapePdfString(fieldName)}) /V {signatureNumber} 0 R /F 4 /Ff 1";
        var multiplePlacements = placements.Count > 1;
        updates.Add(new PdfObjectUpdate(imageNumber, 0, image));
        updates.Add(new PdfObjectUpdate(appearanceNumber, 0, appearance));

        for (var index = 0; index < placements.Count; index++)
        {
            var placement = placements[index];
            var page = structure.GetPage(placement.Pagina);
            if (multiplePlacements && index == 0)
            {
                // Keep the signature field separate so PDF viewers draw both visible marks as stamps.
                updates.Add(new PdfObjectUpdate(
                    fieldNumber,
                    0,
                    $"<< /Type /Annot {signatureField} /Rect [0 0 0 0] /P {page.Reference.ObjectNumber} {page.Reference.Generation} R >>"));
                structure.AddPageAnnotation(page, fieldNumber);
            }

            var annotationNumber = multiplePlacements ? nextObjectNumber++ : fieldNumber;
            var entries = multiplePlacements
                ? $"/Subtype /Stamp /F {PrintReadOnlyLockedAnnotationFlags}"
                : signatureField;
            var annotation = CreateStampAnnotation(page, placement, appearanceNumber, entries);
            updates.Add(new PdfObjectUpdate(annotationNumber, 0, annotation));
            structure.AddPageAnnotation(page, annotationNumber);
        }

        updates.AddRange(structure.SerializeUpdates().Select(update =>
            new PdfObjectUpdate(checked((int)update.Reference.ObjectNumber), update.Reference.Generation, update.Body)));

        var signatureSize = timestampService?.IsEnabled == true
            ? TimestampedReservedSignatureBytes
            : Math.Max(
                MinimumReservedSignatureBytes,
                (await CreateSignature(
                    new byte[] { 0 },
                    signingCertificate,
                    certificates,
                    timestampService: null,
                    cancellationToken: cancellationToken)).Length + 2048);
        updates.Insert(
            0,
            new PdfObjectUpdate(
                signatureNumber,
                0,
                BuildSignatureObject(signatureSize, reason, location)));

        var suffix = BuildSuffix(
            originalPdf.Length,
            updates,
            nextObjectNumber,
            checked((int)structure.Root.ObjectNumber),
            structure.Root.Generation,
            structure.PreviousXref);
        var preliminary = Combine(originalPdf, suffix.Bytes);
        var contentsHexStart = originalPdf.Length + suffix.ContentsHexStart;
        var contentsStart = contentsHexStart - 1;
        var contentsEnd = contentsHexStart + suffix.ContentsHexLength + 1;
        var byteRangeValues = new[]
        {
            0L,
            contentsStart,
            contentsEnd,
            preliminary.Length - contentsEnd
        };
        var byteRangeValue = string.Join(
            " ",
            byteRangeValues.Skip(1).Select(value =>
                value.ToString("D" + ByteRangeDigits, CultureInfo.InvariantCulture)));
        var byteRangePlaceholder =
            "[0 "
            + new string('0', ByteRangeDigits)
            + " "
            + new string('0', ByteRangeDigits)
            + " "
            + new string('0', ByteRangeDigits)
            + "]";
        var byteRangeReplacement = "[0 " + byteRangeValue + "]";
        ReplaceAscii(
            preliminary,
            originalPdf.Length + suffix.ByteRangeOffset,
            byteRangePlaceholder,
            byteRangeReplacement);

        var signedContent = new byte[preliminary.Length - (contentsEnd - contentsStart)];
        Buffer.BlockCopy(preliminary, 0, signedContent, 0, contentsStart);
        Buffer.BlockCopy(
            preliminary,
            contentsEnd,
            signedContent,
            contentsStart,
            preliminary.Length - contentsEnd);
        var cmsHex = Convert.ToHexString(
            await CreateSignature(
                signedContent,
                signingCertificate,
                certificates,
                timestampService,
                cancellationToken));
        if (cmsHex.Length > suffix.ContentsHexLength)
        {
            throw new InvalidOperationException("El espacio reservado para la firma CMS es insuficiente.");
        }

        Encoding.ASCII.GetBytes(cmsHex).CopyTo(preliminary, contentsHexStart);
        for (var index = contentsHexStart + cmsHex.Length;
             index < contentsHexStart + suffix.ContentsHexLength;
             index++)
        {
            preliminary[index] = (byte)'0';
        }

        return preliminary;
    }

    private static IncrementalSuffix BuildSuffix(
        int originalLength,
        IReadOnlyList<PdfObjectUpdate> updates,
        int nextObjectNumber,
        int rootNumber,
        int rootGeneration,
        long previousXref)
    {
        var builder = new StringBuilder("\n");
        var offsets = new Dictionary<int, int>();
        var byteRangeOffset = -1;
        var contentsHexStart = -1;
        var contentsHexLength = -1;
        foreach (var update in updates)
        {
            var builderOffset = Encoding.Latin1.GetByteCount(builder.ToString());
            offsets[update.Number] = originalLength + builderOffset;
            var objectText = update.Number
                + " "
                + update.Generation
                + " obj\n"
                + update.Body
                + "\nendobj\n";
            if (update.Number == updates[0].Number)
            {
                byteRangeOffset = builderOffset + objectText.IndexOf("[0 ", StringComparison.Ordinal);
                var contentsMarker = objectText.IndexOf(
                    "/Contents <",
                    StringComparison.Ordinal);
                var contentsStartInObject = contentsMarker + "/Contents <".Length;
                var contentsEndInObject = objectText.IndexOf(
                    '>',
                    contentsStartInObject);
                contentsHexStart = builderOffset + contentsStartInObject;
                contentsHexLength = contentsEndInObject - contentsStartInObject;
            }

            builder.Append(objectText);
        }

        var xrefOffset = Encoding.Latin1.GetByteCount(builder.ToString()) + originalLength;
        builder.Append("xref\n");
        foreach (var group in offsets.OrderBy(item => item.Key))
        {
            builder.Append(group.Key.ToString(CultureInfo.InvariantCulture));
            builder.Append(" 1\n");
            builder.Append(group.Value.ToString("D10", CultureInfo.InvariantCulture));
            var generation = updates.Single(update => update.Number == group.Key).Generation;
            builder.Append(' ');
            builder.Append(generation.ToString("D5", CultureInfo.InvariantCulture));
            builder.Append(" n \n");
        }

        builder.Append("trailer\n<<\n/Size ");
        builder.Append(nextObjectNumber.ToString(CultureInfo.InvariantCulture));
        builder.Append("\n/Root ");
        builder.Append(rootNumber.ToString(CultureInfo.InvariantCulture));
        builder.Append(' ');
        builder.Append(rootGeneration.ToString(CultureInfo.InvariantCulture));
        builder.Append(" R\n/Prev ");
        builder.Append(previousXref.ToString(CultureInfo.InvariantCulture));
        builder.Append("\n>>\nstartxref\n");
        builder.Append(xrefOffset.ToString(CultureInfo.InvariantCulture));
        builder.Append("\n%%EOF\n");

        return new IncrementalSuffix(
            Encoding.Latin1.GetBytes(builder.ToString()),
            byteRangeOffset,
            contentsHexStart,
            contentsHexLength);
    }

    private static string BuildSignatureObject(
        int reservedSignatureBytes,
        string? reason,
        string? location)
    {
        var contents = new string('0', reservedSignatureBytes * 2);
        var date = DateTime.UtcNow.ToString("yyyyMMddHHmmss'Z'", CultureInfo.InvariantCulture);
        return "<<\n/Type /Sig\n/Filter /Adobe.PPKLite\n"
            + "/SubFilter /adbe.pkcs7.detached\n"
            + "/ByteRange [0 "
            + new string('0', ByteRangeDigits)
            + " "
            + new string('0', ByteRangeDigits)
            + " "
            + new string('0', ByteRangeDigits)
            + "]\n/Contents <"
            + contents
            + ">\n/M (D:"
            + date
            + ")\n/Reason ("
            + EscapePdfString(reason)
            + ")\n/Location ("
            + EscapePdfString(location)
            + ")\n>>";
    }

    private static async Task<byte[]> CreateSignature(
        byte[] content,
        X509Certificate2 signingCertificate,
        X509Certificate2Collection certificates,
        Rfc3161TimestampService? timestampService,
        CancellationToken cancellationToken)
    {
        var cms = new SignedCms(new ContentInfo(content), detached: true);
        var signer = new CmsSigner(
            SubjectIdentifierType.IssuerAndSerialNumber,
            signingCertificate)
        {
            DigestAlgorithm = Sha256Oid,
            IncludeOption = X509IncludeOption.EndCertOnly
        };
        signer.SignedAttributes.Add(new Pkcs9SigningTime(DateTime.UtcNow));
        foreach (var certificate in certificates)
        {
            if (!string.Equals(
                    certificate.Thumbprint,
                    signingCertificate.Thumbprint,
                    StringComparison.OrdinalIgnoreCase)
                && !string.Equals(
                    certificate.Subject,
                    certificate.Issuer,
                    StringComparison.OrdinalIgnoreCase))
            {
                signer.Certificates.Add(certificate);
            }
        }

        cms.ComputeSignature(signer, silent: true);
        return timestampService is not null && timestampService.IsEnabled
            ? await timestampService.AddTimestampAsync(cms, cancellationToken)
            : cms.Encode();
    }

    private static string CreateImageObject(byte[] stampPng)
    {
        using var bitmap = SKBitmap.Decode(stampPng)
            ?? throw new InvalidOperationException("No se pudo preparar la imagen del estampado.");
        var rgb = new byte[bitmap.Width * bitmap.Height * 3];
        var offset = 0;
        for (var y = 0; y < bitmap.Height; y++)
        {
            for (var x = 0; x < bitmap.Width; x++)
            {
                var color = bitmap.GetPixel(x, y);
                rgb[offset++] = color.Red;
                rgb[offset++] = color.Green;
                rgb[offset++] = color.Blue;
            }
        }

        using var compressed = new MemoryStream();
        using (var zlib = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
        {
            zlib.Write(rgb);
        }

        return "<< /Type /XObject /Subtype /Image /Width "
            + bitmap.Width
            + " /Height "
            + bitmap.Height
            + " /ColorSpace /DeviceRGB /BitsPerComponent 8 /Mask [255 255 255 255 255 255] /Filter /FlateDecode /Length "
            + compressed.Length
            + " >>\nstream\n"
            + Encoding.Latin1.GetString(compressed.ToArray())
            + "\nendstream";
    }

    private static string CreateAppearanceObject(
        int imageNumber,
        double width,
        double height)
    {
        var content = "q\n"
            + FormatNumber(width)
            + " 0 0 "
            + FormatNumber(height)
            + " 0 0 cm\n/Im1 Do\nQ\n";
        return "<< /Type /XObject /Subtype /Form /BBox [0 0 "
            + FormatNumber(width)
            + " "
            + FormatNumber(height)
            + "] /Resources << /XObject << /Im1 "
            + imageNumber
            + " 0 R >> >> /Length "
            + Encoding.ASCII.GetByteCount(content)
            + " >>\nstream\n"
            + content
            + "endstream";
    }

    private static string CreateStampAnnotation(
        IncrementalPdfStructure.Page page,
        StampPlacement placement,
        int appearanceNumber,
        string entries)
    {
        var width = placement.AnchoMm * 72d / 25.4d;
        var height = width * StampHeightRatio;
        var x = placement.XMm * 72d / 25.4d;
        var y = page.Top - (placement.YMm * 72d / 25.4d) - height;
        return $"<< /Type /Annot {entries} /Rect [{FormatNumber(x)} {FormatNumber(y)} "
            + $"{FormatNumber(x + width)} {FormatNumber(y + height)}] /P {page.Reference.ObjectNumber} {page.Reference.Generation} R "
            + $"/AP << /N {appearanceNumber} 0 R >> >>";
    }

    private static string FormatNumber(double value) =>
        value.ToString("0.####", CultureInfo.InvariantCulture);

    private static string EscapePdfString(string? value) =>
        (value ?? string.Empty)
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("(", "\\(", StringComparison.Ordinal)
            .Replace(")", "\\)", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal)
            .Replace("\n", " ", StringComparison.Ordinal);

    private static byte[] Combine(byte[] original, byte[] suffix)
    {
        var result = new byte[original.Length + suffix.Length];
        Buffer.BlockCopy(original, 0, result, 0, original.Length);
        Buffer.BlockCopy(suffix, 0, result, original.Length, suffix.Length);
        return result;
    }

    private static void ReplaceAscii(
        byte[] target,
        int offset,
        string oldValue,
        string newValue)
    {
        if (oldValue.Length != newValue.Length)
        {
            throw new InvalidOperationException("La sustitución PDF alteraría el tamaño de la revisión.");
        }

        var oldBytes = Encoding.ASCII.GetBytes(oldValue);
        var newBytes = Encoding.ASCII.GetBytes(newValue);
        if (!target.AsSpan(offset, oldBytes.Length).SequenceEqual(oldBytes))
        {
            throw new InvalidOperationException("No se encontró el ByteRange reservado.");
        }

        newBytes.CopyTo(target, offset);
    }

    private sealed record PdfObjectUpdate(int Number, int Generation, string Body);

    private sealed record IncrementalSuffix(
        byte[] Bytes,
        int ByteRangeOffset,
        int ContentsHexStart,
        int ContentsHexLength);
}
