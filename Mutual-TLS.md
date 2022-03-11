Chia RPC uses [Mutual TLS](https://codeburst.io/mutual-tls-authentication-mtls-de-mystified-11fa2a52e9cf) to secure and authenticate both the server and the client. This means that the client authenticates the connection with keys that the server knows about and trusts. `mutualTLS` is included in the [OpenAPI 3.1.0 spec](https://www.openapis.org/blog/2021/02/18/openapi-specification-3-1-released), but that version is not yet widely supported by tooling. _March 2022_

To secure and authenticate from the client it will need the private certificates generated on the server. For instance `private_full_node.crt` and `private_full_node.key` from the server are needed to connect to the full node interface.

C# example of setting client certificates:

```csharp
using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Net.Http;
using System.Net.Security;

var handler = new SocketsHttpHandler();
handler.SslOptions.ClientCertificates = GetCerts(Endpoint.CertPath, Endpoint.KeyPath);

/// <summary>
/// Constructs an ephemeral <see cref="X509Certificate2"/> from a crt and key stored as files
/// </summary>
/// <param name="certPath">The full path the public cert (.crt)</param>
/// <param name="keyPath">The full path to the RSA encoded private key (.key)</param>
/// <returns>An ephemeral certificate that can be used for WSS and HTTPS authentication</returns>
public static X509Certificate2Collection GetCerts(string certPath, string keyPath)
{
    if (!File.Exists(certPath))
    {
        throw new FileNotFoundException($"crt file {certPath} not found");
    }

    if (!File.Exists(keyPath))
    {
        throw new FileNotFoundException($"key file {keyPath} not found");
    }

    using X509Certificate2 cert = new(certPath);
    using StreamReader streamReader = new(keyPath);

    var base64 = new StringBuilder(streamReader.ReadToEnd())
        .Replace("-----BEGIN RSA PRIVATE KEY-----", string.Empty)
        .Replace("-----END RSA PRIVATE KEY-----", string.Empty)
        .Replace(Environment.NewLine, string.Empty)
        .ToString();

    using var rsa = RSA.Create();
    rsa.ImportRSAPrivateKey(Convert.FromBase64String(base64), out _);

    using var certWithKey = cert.CopyWithPrivateKey(rsa);
    var ephemeralCert = new X509Certificate2(certWithKey.Export(X509ContentType.Pkcs12));

    return new X509Certificate2Collection(ephemeralCert);
}
```