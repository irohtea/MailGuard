namespace MailGuard.Core.Models;
/// <summary>
/// Represents an email and stores its extracted information.
/// </summary>
public class EmailMessage
{
   public string Subject { get; set; } = string.Empty;

   public string From { get; set; } = string.Empty;

   public string To { get; set; } = string.Empty;

   public string ReplyTo { get; set; } = string.Empty;

   public string MessageId { get; set; } = string.Empty;

   public string TextBody { get; set; } = string.Empty;

   //get or set html body
   public string HtmlBody { get; set; } = string.Empty;

   public List<string> Attachments { get; set; } = new();

   // public Dictionary<string, string> Headers { get; set; } = new();
   public List<KeyValuePair<string, string>> Headers { get; set; } = new();

   public EmailHeaders SecurityHeaders { get; set; } = new();
}