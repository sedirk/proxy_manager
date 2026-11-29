#include <array>
#include <iostream>
#include <stdexcept>

#include "dns_udp_multiplexer.h"
#include "flowdesk_capture_policy.h"
#include "../net/ip_endpoint.h"

int main()
{
    using namespace proxy::flowdesk;
    const std::wstring path = LR"(C:\Apps\Editor.exe)";
    const std::wstring device = LR"(\Device\HarddiskVolume7\Apps\Editor.exe)";
    const auto to_device = [&](const std::wstring& dos) {
        return same_text(dos, path) ? device : L"";
    };
    const auto matches = [&](const std::wstring& rule) {
        return exact_owner(rule, L"Editor.exe", path, device, to_device);
    };
    auto require = [](bool result, const char* name) {
        if (!result) throw std::runtime_error(name);
    };
    require(matches(L"editor.EXE"), "exact basename");
    require(!matches(L"Editor") && !matches(L"itor.exe") && !matches(L""), "partial / empty names");
    require(!exact_owner(L"Editor.exe", L"Editor.exe.old", path, device, to_device), "name prefix");
    require(matches(L"c:/Apps/EDITOR.exe") && matches(LR"(\\?\C:\Apps\Editor.exe)"), "DOS paths");
    require(matches(LR"(\??\C:\Apps\Editor.exe)") && matches(device), "native paths");
    require(!matches(LR"(Apps\Editor.exe)") && !matches(LR"(C:\Other\Editor.exe)"), "partial / wrong paths");
    require(!exact_owner(path, L"Editor.exe.old", path + L".old", device + L".old", to_device), "path prefix");
    require(exact_owner(path, L"Editor.exe", device, L"", to_device), "DOS selector / NT observation");
    require(exact_owner(LR"(\\server\share\Editor.exe)", L"Editor.exe",
                        LR"(\\?\UNC\server\share\editor.exe)", L"", to_device), "UNC");
    require(!eligible_adapter(true, 0) && eligible_adapter(true, 1280) && eligible_adapter(true, 1500)
            && !eligible_adapter(true, 1501) && !eligible_adapter(true, 9000)
            && !eligible_adapter(true, 65536u + 1500) && !eligible_adapter(false, 1500), "hardware and MTU");
    const auto self = image_path(GetCurrentProcess(), 0);
    require(!self.empty() && verified_process(GetCurrentProcessId(), self, to_device), "own process and SID");
    require(!verified_process(GetCurrentProcessId(), L"unrelated.exe", to_device), "wrong live image");
    require(!verified_process(0, self, to_device), "unattributed process");

    unsigned attempts{};
    require(select_listener(true, 0, [&](const uint16_t port) {
        require(port == 45200 + attempts++, "sequential exclusive attempts");
        return port == 45455 ? bind_result::bound : bind_result::occupied;
    }) && attempts == 256, "range endpoint");
    attempts = 0;
    require(!select_listener(true, 0, [&](const uint16_t) { ++attempts; return bind_result::occupied; })
            && attempts == 256, "full range stays closed");
    attempts = 0;
    require(!select_listener(true, 0, [&](const uint16_t) { ++attempts; return bind_result::failed; })
            && attempts == 1, "unrecoverable socket setup failure");
    require(select_listener(false, 0, [](const uint16_t port) {
        return port == 0 ? bind_result::bound : bind_result::failed;
    }), "ordinary listener keeps its requested port");

    using session = net::ip_session<std::string>;
    const std::unordered_map<session, uint16_t> pending{
        {session{"192.0.2.1", "198.51.100.1", 53987, 45200}, 443},
        {session{"192.0.2.1", "198.51.100.2", 53987, 45200}, 8443},
    };
    require(pending.at({"192.0.2.1", "198.51.100.2", 53987, 45200}) == 8443, "distinct peer");
    require(!pending.contains({"192.0.2.9", "198.51.100.1", 53987, 45200})
            && !pending.contains({"192.0.2.1", "198.51.100.9", 53987, 45200})
            && !pending.contains({"192.0.2.1", "198.51.100.1", 53900, 45200})
            && !pending.contains({"192.0.2.1", "198.51.100.1", 53987, 45211}), "unrelated accepts");

    const std::array<uint8_t, 4> local{127, 0, 0, 1}, remote{192, 0, 2, 12};
    const std::array<uint8_t, 16> mapped{0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1};
    const std::array<uint8_t, 16> v6{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    const auto local_user = [&](const auto& address, const char* username) {
        return tcp_username(std::pair<std::string, std::string>{username, "test-secret"},
                            proxy::is_loopback_address(address.data(), address.size()), 52901);
    };
    for (const auto& username : {local_user(local, "FlowDeskOriginalPort"),
                                 local_user(v6, "FlowDeskOriginalPort"),
                                 local_user(mapped, "FlowDeskOriginalPort")})
        require(username == "52901", "loopback original source port");
    require(local_user(remote, "FlowDeskOriginalPort") == "FlowDeskOriginalPort", "remote username");
    require(local_user(local, "sample") == "sample", "ordinary username");
    require(!tcp_username(std::nullopt, true, 52901), "no-auth");
    std::cout << "FlowDesk native policy checks passed\n";
}
