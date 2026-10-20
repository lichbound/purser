// Windows CNG bridge. Only synthetic/data keys enter this program, via stdin.
// Built with the Windows .NET Framework compiler; no execution-policy changes.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

public static class PurserTpm {
    public static int Main() {
        Console.OutputEncoding = new UTF8Encoding(false);
        JavaScriptSerializer json = new JavaScriptSerializer();
        try {
            string input = Console.In.ReadToEnd();
            if (input.Length > 4096) throw new ArgumentException("Request too large");
            Dictionary<string, object> request = json.Deserialize<Dictionary<string, object>>(input);
            foreach (string field in request.Keys)
                if (field != "op" && field != "key" && field != "data")
                    throw new ArgumentException("Invalid request fields");
            string op = (string)request["op"], name = (string)request["key"];
            if (!Regex.IsMatch(name, @"\APurser\.Locker\.(Test\.[a-f0-9]{32}|State\.[a-f0-9]{64})\z") ||
                (op != "create" && op != "wrap" && op != "unwrap"))
                throw new ArgumentException("Invalid key-wrapping request");
            CngProvider provider = new CngProvider("Microsoft Platform Crypto Provider");
            CngKey key;
            if (op == "create") {
                if (request.ContainsKey("data")) throw new ArgumentException("Create accepts no data");
                CngKeyCreationParameters parameters = new CngKeyCreationParameters();
                parameters.Provider = provider;
                parameters.ExportPolicy = CngExportPolicies.None;
                parameters.KeyUsage = CngKeyUsages.Decryption;
                parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
                key = CngKey.Exists(name, provider) ? CngKey.Open(name, provider) :
                    CngKey.Create(CngAlgorithm.Rsa, name, parameters);
            } else {
                key = CngKey.Open(name, provider);
            }
            using (key) {
                if (key.Provider.Provider != "Microsoft Platform Crypto Provider" || key.IsMachineKey ||
                    key.ExportPolicy != CngExportPolicies.None)
                    throw new CryptographicException("Non-exportable user TPM key required");
                using (RSACng rsa = new RSACng(key)) {
                    if (rsa.KeySize != 2048) throw new CryptographicException("Unexpected RSA size");
                    Dictionary<string, object> result = new Dictionary<string, object> {
                        { "ok", true }, { "provider", key.Provider.Provider }, { "machine", key.IsMachineKey },
                        { "export_policy", key.ExportPolicy.ToString() }, { "bits", rsa.KeySize }
                    };
                    if (op == "wrap") {
                        byte[] data = Convert.FromBase64String((string)request["data"]);
                        if (data.Length != 32) throw new ArgumentException("A data key must be 32 bytes");
                        result["data"] = Convert.ToBase64String(rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256));
                        Array.Clear(data, 0, data.Length);
                    } else if (op == "unwrap") {
                        byte[] data = Convert.FromBase64String((string)request["data"]);
                        if (data.Length != 256) throw new ArgumentException("Unexpected wrapped-key length");
                        byte[] plain = rsa.Decrypt(data, RSAEncryptionPadding.OaepSHA256);
                        if (plain.Length != 32) throw new CryptographicException("Unexpected data-key length");
                        result["data"] = Convert.ToBase64String(plain);
                        Array.Clear(plain, 0, plain.Length);
                    }
                    Console.WriteLine(json.Serialize(result));
                }
            }
            return 0;
        } catch (Exception error) {
            Console.WriteLine(json.Serialize(new Dictionary<string, object> {
                { "ok", false }, { "error", error.Message }, { "type", error.GetType().FullName },
                { "hresult", error.HResult.ToString("X8") }
            }));
            return 1;
        }
    }
}
