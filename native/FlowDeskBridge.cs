// Local TCP capture adapter for the ProxiFyre 2.7.0 managed API. One parent
// owns the pipe. EOF (including a parent crash) releases the native engine.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Web.Script.Serialization;
using Socksifier;

internal sealed class CaptureBinding {
    public string application { get; set; }
    public int port { get; set; }
    public string secret { get; set; }
}

internal static class FlowDeskBridge {
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();

    [DllImport("socksify.dll", CallingConvention = CallingConvention.Cdecl, ExactSpelling = true)]
    private static extern uint FlowDeskCheckFilterAvailability();

    private static void Associate(Socksifier.Socksifier engine, Dictionary<int, IntPtr> proxies,
                                  CaptureBinding binding) {
        if (binding == null || String.IsNullOrWhiteSpace(binding.application) ||
            binding.port < 1 || binding.port > 65535 || binding.application.IndexOfAny(new[] {'*', '?'}) >= 0 ||
            String.IsNullOrEmpty(binding.secret) || binding.secret.Length < 32 || binding.secret.Length > 96)
            throw new InvalidDataException();
        IntPtr handle;
        if (!proxies.TryGetValue(binding.port, out handle)) {
            handle = engine.AddSocks5Proxy("127.0.0.1:" + binding.port, "FlowDeskOriginalPort", binding.secret,
                SupportedProtocolsEnum.TCP, SupportedAddressFamiliesEnum.BOTH, true);
            if (handle.ToInt64() == -1) throw new InvalidOperationException("listener");
            proxies.Add(binding.port, handle);
        }
        if (!engine.AssociateProcessNameToProxy(binding.application, handle))
            throw new InvalidOperationException("association");
    }

    private static int Run() {
        if (!Object.Equals(typeof(Socksifier.Socksifier).GetField("FlowDeskRoutingAbi").GetRawConstantValue(), 1))
            throw new InvalidOperationException("incompatible capture library");
        string line = Console.ReadLine();
        if (line == null || line.Length > 262144) return 2;
        var bindings = Json.Deserialize<CaptureBinding[]>(line);
        if (bindings == null || bindings.Length == 0 || bindings.Length > 256) return 2;
        // The driver has a single filter table for this computer. Never replace a
        // configuration installed by a different client.
        switch (FlowDeskCheckFilterAvailability()) {
            case 0: break;
            case 2: return 7;
            case 3: return 8;
            default: return 6;
        }
        using (var engine = Socksifier.Socksifier.GetInstance(LogLevel.Error, true)) {
            var proxies = new Dictionary<int, IntPtr>();
            foreach (var binding in bindings) Associate(engine, proxies, binding);
            if (!engine.Start()) return 9;
            try {
                Console.WriteLine("READY");
                Console.Out.Flush();
                while ((line = Console.ReadLine()) != null) {
                    if (line == "STOP") break;
                    if (line.Length > 16384) return 2;
                    Associate(engine, proxies, Json.Deserialize<CaptureBinding>(line));
                    Console.WriteLine("ADDED");
                    Console.Out.Flush();
                }
            } finally { engine.Stop(); }
        }
        return 0;
    }

    public static int Main() {
        try {
            // Do not let two instances replace each other's adapter filter table.
            using (var mutex = new Mutex(false, @"Global\FlowDesk.ProcessRouting.PacketFilter.v1")) {
                bool owned;
                try { owned = mutex.WaitOne(0); } catch (AbandonedMutexException) { owned = true; }
                if (!owned) return 4;
                try { return Run(); } finally { mutex.ReleaseMutex(); }
            }
        } catch (Exception ex) {
            Console.Error.WriteLine("FlowDeskBridge: " + ex.GetType().Name + " (" + ex.HResult + ")");
            return 5;
        }
    }
}
