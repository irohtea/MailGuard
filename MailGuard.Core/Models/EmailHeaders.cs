
namespace MailGuard.Core.Models;
/// <summary>
/// Stores selected email headers that are useful
/// for security analysis and phishing detection.
/// </summary>
public class EmailHeaders
{
   public List<string> From { get; set; } = new();
   public List<string> ReplyTo { get; set; } = new();
   public List<string> ReturnPath { get; set; } = new();

   public List<string> Received { get; set; } = new();

   public List<string> ReceivedSpf { get; set; } = new();
   public List<string> AuthenticationResults { get; set; } = new();
   public List<string> DkimSignature { get; set; } = new();
}
