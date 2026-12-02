using System.Buffers.Text;
using System.Text;
using API.Firma.Models;
using UglyToad.PdfPig;
using UglyToad.PdfPig.Core;
using UglyToad.PdfPig.Tokens;
using UglyToad.PdfPig.Writer;

namespace API.Firma.Services;

// Resolve the live objects through the xref chain, including hybrid /XRefStm
// sections. Only the changed dictionaries and arrays are written back.
internal sealed class IncrementalPdfStructure : IDisposable
{
    private readonly PdfDocument _document;
    private readonly Dictionary<IndirectReference, IToken> _updates = new();
    private readonly Dictionary<int, Page> _pages = new();

    private IncrementalPdfStructure(PdfDocument document, long previousXref)
    {
        _document = document;
        PreviousXref = previousXref;
    }

    internal IndirectReference Root => _document.Structure.Trailer.Root;
    internal long PreviousXref { get; }
    internal int FirstFreeNumber => checked((int)Math.Max(_document.Structure.Trailer.Size,
        _document.Structure.CrossReferenceTable.ObjectOffsets.Keys.Max(id => id.ObjectNumber) + 1));

    internal static IncrementalPdfStructure Load(byte[] pdf, IReadOnlyList<StampPlacement> placements)
    {
        var previousXref = ReadLastXrefOffset(pdf);
        var document = PdfDocument.Open(pdf, new ParsingOptions { UseLenientParsing = false });
        var structure = new IncrementalPdfStructure(document, previousXref);
        try
        {
            if (document.IsEncrypted)
                throw new StampValidationException("pdf", "El PDF está cifrado o protegido y no puede modificarse de forma segura.",
                    diagnosticCode: "PDF_ENCRYPTED");
            structure.LoadPages(placements.Select(placement => placement.Pagina).ToHashSet());
            return structure;
        }
        catch
        {
            structure.Dispose();
            throw;
        }
    }

    internal Page GetPage(int number) => _pages[number];

    private static long ReadLastXrefOffset(ReadOnlySpan<byte> pdf)
    {
        // /Prev points to the preceding revision, not to the first table
        // encountered while traversing the chain.
        var index = pdf.LastIndexOf("startxref"u8);
        if (index >= 0)
        {
            var value = pdf[(index + "startxref"u8.Length)..].TrimStart(" \t\r\n\0\f"u8);
            if (Utf8Parser.TryParse(value, out long offset, out _) && offset > 0 && offset < index)
                return offset;
        }

        throw new InvalidOperationException("El PDF no contiene una tabla xref válida.");
    }

    internal void AddSignatureField(int fieldNumber)
    {
        var catalog = Resolve<DictionaryToken>(new IndirectReferenceToken(Root));
        var formEntry = catalog.Data.GetValueOrDefault("AcroForm");
        var form = formEntry is null or NullToken
            ? new DictionaryToken(new Dictionary<NameToken, IToken>())
            : Resolve<DictionaryToken>(formEntry);

        var flags = form.Data.GetValueOrDefault("SigFlags");
        var currentFlags = flags is null or NullToken ? 0 : Resolve<NumericToken>(flags).Int;
        form = AppendReference(form, "Fields", fieldNumber).With("SigFlags", new NumericToken(currentFlags | 3));
        if (formEntry is IndirectReferenceToken reference)
            _updates[reference.Data] = form;
        else
            _updates[Root] = catalog.With("AcroForm", form);
    }

    internal void AddPageAnnotation(Page page, int annotationNumber)
    {
        var dictionary = Resolve<DictionaryToken>(new IndirectReferenceToken(page.Reference));
        var updated = AppendReference(dictionary, "Annots", annotationNumber);
        if (!ReferenceEquals(dictionary, updated))
            _updates[page.Reference] = updated;
    }

    internal IEnumerable<(IndirectReference Reference, string Body)> SerializeUpdates()
    {
        var writer = new TokenWriter();
        using var buffer = new MemoryStream();
        foreach (var (reference, token) in _updates)
        {
            buffer.SetLength(0);
            writer.WriteToken(token, buffer);
            yield return (reference, Encoding.Latin1.GetString(buffer.GetBuffer(), 0, (int)buffer.Length));
        }
    }

    private DictionaryToken AppendReference(DictionaryToken dictionary, string key, int objectNumber)
    {
        var entry = dictionary.Data.GetValueOrDefault(key);
        var entries = entry is null or NullToken ? Array.Empty<IToken>() : Resolve<ArrayToken>(entry).Data;
        var updated = new ArrayToken([.. entries, new IndirectReferenceToken(new IndirectReference(objectNumber, 0))]);
        if (entry is IndirectReferenceToken reference)
        {
            _updates[reference.Data] = updated;
            return dictionary;
        }

        return dictionary.With(key, updated);
    }

    private T Resolve<T>(IToken? entry) where T : class, IToken
    {
        if (entry is IndirectReferenceToken reference)
        {
            entry = _updates.TryGetValue(reference.Data, out var updated)
                ? updated
                : _document.Structure.GetObject(reference.Data).Data;
        }

        return entry as T
            ?? throw new InvalidOperationException("El PDF contiene una referencia o un objeto de tipo inesperado.");
    }

    private void LoadPages(HashSet<int> pageNumbers)
    {
        if (pageNumbers.Any(number => number < 1 || number > _document.NumberOfPages))
            throw new StampValidationException("posiciones", $"El PDF tiene {_document.NumberOfPages} página(s); la página solicitada no existe.");

        var pending = new Stack<(IToken? Entry, ArrayToken? MediaBox)>();
        pending.Push((_document.Structure.Catalog.CatalogDictionary.Data.GetValueOrDefault("Pages"), null));
        var visited = new HashSet<IndirectReference>();
        var pageNumber = 0;
        while (pending.TryPop(out var node) && _pages.Count < pageNumbers.Count)
        {
            if (node.Entry is not IndirectReferenceToken reference || !visited.Add(reference.Data))
                throw new InvalidOperationException("El árbol de páginas del PDF no contiene referencias válidas.");

            var dictionary = Resolve<DictionaryToken>(reference);
            var mediaBox = dictionary.Data.TryGetValue("MediaBox", out var box) ? Resolve<ArrayToken>(box) : node.MediaBox;
            var type = Resolve<NameToken>(dictionary.Data.GetValueOrDefault("Type"));
            if (type.Equals(NameToken.Pages))
            {
                var kids = Resolve<ArrayToken>(dictionary.Data.GetValueOrDefault("Kids"));
                for (var i = kids.Data.Count - 1; i >= 0; i--)
                    pending.Push((kids.Data[i], mediaBox));
                continue;
            }

            if (!type.Equals(NameToken.Page))
                throw new InvalidOperationException("El árbol de páginas contiene un objeto inesperado.");
            if (!pageNumbers.Contains(++pageNumber))
                continue;

            if (mediaBox?.Data.Count != 4)
                throw new InvalidOperationException("La página seleccionada no tiene dimensiones válidas.");
            var top = Math.Max(Resolve<NumericToken>(mediaBox.Data[1]).Double, Resolve<NumericToken>(mediaBox.Data[3]).Double);
            _pages.Add(pageNumber, new Page(reference.Data, top));
        }

        if (_pages.Count != pageNumbers.Count)
            throw new InvalidOperationException("No se encontraron las páginas seleccionadas en el árbol del PDF.");
    }

    public void Dispose() => _document.Dispose();

    internal sealed record Page(IndirectReference Reference, double Top);
}
