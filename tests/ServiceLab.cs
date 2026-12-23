using System.Net.NetworkInformation;
using System.Net.Sockets;
using Xingzhou;

// Acceptance on an explicitly named, directly connected, non-default NIC.
// The normal desktop and this harness share the same SSH and vault code.
internal static class ServiceLab
{
    // Simulate loss of the caller exactly after successful installation, before
    // the separate handover over SSH. No production fault switches.
    sealed class Interrupted : Exception { }
    sealed class StopBeforeHandover : IProgress<string>
    {
        public void Report(string value)
        {
            if (value.StartsWith("正在加密保存节点", StringComparison.Ordinal)) throw new Interrupted();
        }
    }
    public static async Task<int> Run(string[] args)
    {
        try
        {
            if (args is not [var folder, var operation, var mode, var endpoint, var port, var user, var key, var known, var source, var name, var server, var pin, var scope]) return 2;
            if (!DeployTarget.PrivateV4(endpoint) || !DeployTarget.PrivateV4(source) || !Guid.TryParseExact(scope, "N", out var run)) return 2;
            var target = new DeployTarget(endpoint, 22, user, key, known, mode, int.Parse(port));
            target.Check();
            var nic = target.Source();
            if (nic?.Source != source || NetworkInterface.GetAllNetworkInterfaces().Single(n => n.Id == nic.Id).GetIPProperties()
               .GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork)) return 3;
            var (actual, arch) = await new ServerLink(target).Identify(default);
            if (actual != name || arch != "arm64") return 4;
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XingzhouServiceLab-" + run.ToString("N"));
            var storage = new Storage(root);
            var parts = new Components(storage, fn => File.OpenRead(Path.Combine(folder, "packages", fn)));
            Stream Open(string cpu)
            {
                if (cpu != arch) throw new InvalidDataException();
                using var image = Storage.ReadLocal(server, 64 * 1024 * 1024);
                var data = Deployment.ReadImage(image, cpu);
                if (Convert.ToHexString(SHA256.HashData(data)) != pin.ToUpperInvariant()) throw new InvalidDataException();
                return new MemoryStream(data, false);
            }
            var deploy = new Deployment(storage, parts, Open);
            var plan = await deploy.Inspect(target);
            if (plan.Name != name || plan.Architecture != arch || plan.Remote.Source != source) return 5;
            void Print(string prefix, ServerState s) => Console.WriteLine($"{prefix} state={s.State} mode={s.Mode} active={s.Active} enabled={s.Enabled} pid={s.PID} version={s.Version} image={s.SHA256} previous={s.Previous} pendingClient={s.CanClaim}");
            var s = plan.Remote;
            Print("Inspected", s);
            if (operation == "inspect") return 0;
            if (operation == "interrupt")
            {
                if (!plan.CanInstall) return 15;
                try { await deploy.Apply(plan, "install", new StopBeforeHandover()); return 16; }
                catch (Interrupted)
                {
                    var installed = (await deploy.Inspect(target)).Remote;
                    Print("Interrupted", installed);
                    return installed.Running && installed.SHA256 == plan.ImageHash && installed.CanClaim &&
                        !File.Exists(storage.FileOf(Guid.ParseExact(installed.ID, "N"))) ? 0 : 17;
                }
            }
            if (operation != "probe")
            {
                if (operation is not ("install" or "upgrade" or "restart" or "rollback" or "uninstall" or "collect")) return 6;
                s = await deploy.Apply(plan, operation);
                Print("Applied " + operation, s);
                if (operation == "uninstall") return s.State == "absent" ? 0 : 7;
            }
            if (!s.Running || s.CanClaim) return 8;
            var id = Guid.ParseExact(s.ID, "N");
            var node = storage.Load(id);
            if (node.Mode != mode || node.Host != endpoint || node.Port != int.Parse(port)) return 9;
            Console.WriteLine("DPAPI verified. Local vault SHA256=" + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(storage.FileOf(id)))));
            var lines = await deploy.TestLan(plan with { Remote = s });
            foreach (var line in lines) Console.WriteLine(line);
            return lines[4] == "EGRESS VERIFIED" ? 0 : 8;
        }
        catch (InputError e) { Console.WriteLine("INPUT " + e.Message); return 10; }
        catch (Exception e) { Console.WriteLine("FAILED " + e.GetType().Name + " at " + e.TargetSite?.Name); return 11; }
    }
}
