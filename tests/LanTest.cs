using System.Net;
using System.Net.NetworkInformation;
using Xingzhou;

// Receive only a transient trial config via standard input. No profile or
// executable is installed. The engine's trial operation has no TUN inbound.
internal static class LanTest
{
    static bool SameNet(UnicastIPAddressInformation a, IPAddress dest)
    {
        var bytes = a.Address.GetAddressBytes().Zip(a.IPv4Mask.GetAddressBytes(), (x, m) => (byte)(x & m)).ToArray();
        return new IPNetwork(new IPAddress(bytes), a.PrefixLength).Contains(dest);
    }
    public static async Task<int> Run(string artifacts, string protocol, string endpoint, string port, string ip)
    {
        try
        {
            if (protocol is not ("wg" or "awg") || !Validation.IsV4(ip) || !Validation.IsV4(endpoint)) return 2;
            var temp = new char[Import.MaxText + 1];
            int n = await Console.In.ReadBlockAsync(temp, 0, temp.Length);
            if (n < 1 || n > Import.MaxText) return 3;
            var node = Import.Parse(new string(temp, 0, n), "LAN test");
            Array.Clear(temp);
            if (node.Mode != protocol || node.Host != endpoint || node.Port.ToString() != port) return 4;
            return await FromNode(artifacts, node, ip);
        }
        catch (Exception e) { Console.Error.WriteLine("LAN profile failed (" + e.GetType().Name + ")."); return 9; }
    }
    internal static async Task<int> FromNode(string artifacts, Node node, string ip)
    {
        try
        {
            var protocol = node.Mode;
            var endpoint = node.Host;
            if (protocol is not ("wg" or "awg") || !DeployTarget.PrivateV4(ip) || !DeployTarget.PrivateV4(endpoint)) return 2;
            var adapters = from nic in NetworkInterface.GetAllNetworkInterfaces()
                           where nic.OperationalStatus == OperationalStatus.Up && nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet
                           let props = nic.GetIPProperties()
                           from addr in props.UnicastAddresses
                           where addr.Address.ToString() == ip && addr.PrefixLength >= 8 &&
                               SameNet(addr, IPAddress.Parse(endpoint))
                           select new Adapter(nic.Name, ip, props.GetIPv4Properties().Index, nic.Id);
            var nicSelected = adapters.Single();
            string package = Path.GetFullPath(Path.Combine(artifacts, "packages"));
            var parts = new Components(new Storage(), name => File.OpenRead(Path.Combine(package, name)));
            var info = parts.Describe(protocol);
            using var file = Storage.ReadLocal(Path.Combine(artifacts, "engines", info.Name), 60000000);
            if (file.Length != info.Size || Convert.ToHexString(SHA256.HashData(file)) != info.Hash) return 5;
            var settings = new ProcessStartInfo(file.Name)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            settings.ArgumentList.Add("trial");
            using var proc = Process.Start(settings)!;
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(35));
            var error = proc.StandardError.BaseStream.CopyToAsync(Stream.Null);
            var output = proc.StandardOutput.ReadToEndAsync(limit.Token);
            var frame = node.Request(nicSelected);
            try
            {
                await proc.StandardInput.BaseStream.WriteAsync(frame, limit.Token);
                await proc.StandardInput.BaseStream.WriteAsync(new byte[] { 10 }, limit.Token);
                proc.StandardInput.Close();
                await proc.WaitForExitAsync(limit.Token);
                await error;
                var lines = (await output).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                foreach (string line in lines)
                {
                    if (!Regex.IsMatch(line, @"\A(TRIAL (wg|awg) (tcp|udp) 4/4 [0-9.]+ ms|EGRESS (VERIFIED|DNS_FAILED|TLS_FAILED)|PROBE (1|2) (DNS_FAILED|TLS_FAILED|VERIFIED))\z")) return 6;
                    Console.WriteLine(line);
                }
                if (proc.ExitCode != 0 || lines.Length != 5 || !lines[0].StartsWith("TRIAL " + protocol + " tcp ") ||
                     !lines[1].StartsWith("TRIAL " + protocol + " udp ")) return 7;
                return lines[^1] == "EGRESS VERIFIED" ? 0 : 8;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(frame);
                if (!proc.HasExited) proc.Kill();
            }
        }
        catch (Exception e) { Console.Error.WriteLine("LAN trial failed (" + e.GetType().Name + ")."); return 9; }
    }
}
