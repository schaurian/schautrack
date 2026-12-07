import SwiftUI
import shared

/// The whole iOS shell: a window around the shared Compose app, and the OS's URL entry points
/// (the OIDC redirect, an invite link) handed to Kotlin.
@main
struct SchautrackApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) var delegate

    var body: some Scene {
        WindowGroup {
            ComposeRoot()
                // The Compose app pads its own safe areas and the keyboard (imePadding).
                .ignoresSafeArea(.all)
                .ignoresSafeArea(.keyboard)
                .onOpenURL { url in IosLinks.shared.open(url: url.absoluteString) }
                .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                    guard let url = activity.webpageURL else { return }
                    IosLinks.shared.open(url: url.absoluteString)
                }
        }
    }
}

/// A cold launch from a link arrives here, before the SwiftUI scene exists.
class AppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        if let url = options?[.url] as? URL {
            IosLinks.shared.open(url: url.absoluteString)
        }
        return true
    }
}

private struct ComposeRoot: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> UIViewController {
        MainViewControllerKt.MainViewController()
    }

    func updateUIViewController(_ controller: UIViewController, context: Context) {}
}
