
using System.Text.RegularExpressions;
using AngleSharp.Html.Parser;
using MailGuard.Core.Models;

namespace MailGuard.Core.Analyzers;

/// <summary>
/// Extracts URL-like strings from the text and HTML parts of an email.
/// </summary>
public class UrlExtractor
{
   // Extracts URL-like strings from plain text.
   private List<string> ExtractFromText(string text)
   {
      var urls = new List<string>();

      // Find HTTP/HTTPS links and standalone URL-like strings.
      var matches = Regex.Matches(
       text,
       @"https?://[^\s<>""']+",
       RegexOptions.IgnoreCase
   );

      foreach (Match match in matches)
      {
         string url = match.Value.TrimEnd('.', ',', ';', ')', ']', '}');

         if (!string.IsNullOrWhiteSpace(url))
         {
            urls.Add(url);
         }
      }

      return urls;
   }

   // Extracts links from HTML ahref attributes.
   private List<string> ExtractFromHtml(string html)
   {
      var urls = new List<string>();

      var document = new HtmlParser().ParseDocument(html);

      foreach (var link in document.QuerySelectorAll("a[href]"))
      {
         string? url = link.GetAttribute("href");

         if (!string.IsNullOrWhiteSpace(url))
         {
            urls.Add(url);
         }
      }

      return urls;
   }

   //Extracts URLs from both email  and body formats.
   public List<string> Extract(EmailMessage email)
   {
      var urls = new List<string>();

      if (!string.IsNullOrWhiteSpace(email.TextBody))
      {
         urls.AddRange(ExtractFromText(email.TextBody));
      }

      if (!string.IsNullOrWhiteSpace(email.HtmlBody))
      {
         urls.AddRange(ExtractFromHtml(email.HtmlBody));
      }

      return urls
          .Distinct(StringComparer.OrdinalIgnoreCase)
          .ToList();
   }
}
