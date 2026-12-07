using MailGuard.Core.Models;
using MimeKit;

namespace MailGuard.Core.Parser;
/// <summary>
/// Reads and parses EML files and converts their contents
/// into an EmailMessage model.
/// </summary>
public class EmailParser
{
   /// <summary>
   /// Loads an EML file and extracts its main information,
   /// attachments and security-related email headers.
   /// </summary>
   public EmailMessage Parse(string filePath)
   {

      var message = MimeMessage.Load(filePath);
      // сreaet our own email model and copy the basic information.
      var email = new EmailMessage
      {
         Subject = message.Subject ?? string.Empty,
         From = message.From.ToString(),
         To = message.To.ToString(),
         ReplyTo = message.ReplyTo.ToString(),
         MessageId = message.MessageId ?? string.Empty,
         TextBody = message.TextBody ?? string.Empty,
         HtmlBody = message.HtmlBody ?? string.Empty
      };


      foreach (var attachment in message.Attachments)
      {
         // Extract attachment filenames.
         // Attachments are not opened or executed.
         if (attachment is MimePart part)
         {
            email.Attachments.Add(part.FileName ?? "unnamed attachment");
         }
      }


      foreach (var header in message.Headers)
      {
         // Store every header, including headers that appear multiple times
         email.Headers.Add(
            new KeyValuePair<string, string>(
               header.Field,
               header.Value
            )
         );

         // collect selected security-related headers
         // in a separate structure for easier analysis.
         switch (header.Field.ToLowerInvariant())
         {
            case "from":
               email.SecurityHeaders.From.Add(header.Value);
               break;

            case "reply-to":
               email.SecurityHeaders.ReplyTo.Add(header.Value);
               break;

            case "return-path":
               email.SecurityHeaders.ReturnPath.Add(header.Value);
               break;

            case "received":
               email.SecurityHeaders.Received.Add(header.Value);
               break;

            case "received-spf":
               email.SecurityHeaders.ReceivedSpf.Add(header.Value);
               break;

            case "authentication-results":
               email.SecurityHeaders.AuthenticationResults.Add(header.Value);
               break;

            case "dkim-signature":
               email.SecurityHeaders.DkimSignature.Add(header.Value);
               break;
         }
      }


      return email;
   }


}