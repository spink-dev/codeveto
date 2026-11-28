using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.SqlClient;

namespace Shop;

/// <summary>
/// Orders with parameterised commands. Never write
/// <c>new SqlCommand($"SELECT * FROM orders WHERE name = '{name}'")</c>.
/// </summary>
public sealed class OrderStore
{
    private readonly SqlConnection _connection;

    public OrderStore(SqlConnection connection) => _connection = connection;

    public SqlDataReader FindByName(string name)
    {
        var cmd = new SqlCommand("SELECT * FROM orders WHERE name = @name", _connection);
        cmd.Parameters.AddWithValue("@name", name);
        return cmd.ExecuteReader();
    }

    public int Count()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM orders";
        return (int)cmd.ExecuteScalar()!;
    }

    public Order? Parse(string json) => JsonSerializer.Deserialize<Order>(json);

    public void Export(string dir)
    {
        var start = new ProcessStartInfo("pg_dump", $"--table=orders --file={dir}/orders.sql")
        {
            UseShellExecute = false,
        };
        Process.Start(start)?.WaitForExit();
    }

    public static HttpClient Client() => new(new HttpClientHandler());

    public static string ResetToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16));

    public static int Jitter() => Random.Shared.Next(100);

    public static string Etag(byte[] body) => Convert.ToHexString(MD5.HashData(body));
}

public sealed record Order(int Id, string Name);
