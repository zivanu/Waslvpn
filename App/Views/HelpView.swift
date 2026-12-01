import SwiftUI

struct HelpView: View {
    var body: some View {
        List {
            Section("Getting Started") {
                Text("Tap + to add a profile. Enter the SSTP server address, your username and password, then turn on the switch.")
                Text("The first time you save a profile, iOS asks for permission to add a VPN configuration. Tap Allow.")
            }
            Section("Hostname") {
                Text("Use Hostname when you connect to an IP address but the server certificate is issued for a domain name.")
            }
            Section("Certificates") {
                Text("Keep certificate verification on. Turn it off only for servers with a self-signed certificate that you control.")
            }
            Section("Troubleshooting") {
                Text("“Wrong username or password”: check your credentials. On Windows servers, try DOMAIN\\username.")
                Text("“Unsupported authentication method”: the server may only allow PAP. Enable PAP in the profile if you trust the server.")
                Text("If pages don't load after connecting, try a lower MTU such as 1300.")
            }
        }
        .navigationTitle("Help")
    }
}
