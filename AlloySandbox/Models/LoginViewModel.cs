using System.ComponentModel.DataAnnotations;

namespace AlloySandbox.Models;

public class LoginViewModel
{
    [Required]
    public string Username { get; set; }

    [Required]
    public string Password { get; set; }
}
