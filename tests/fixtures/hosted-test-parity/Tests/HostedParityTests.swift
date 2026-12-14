import CoreData
import Foundation
import Security
import UIKit
import XCTest
@testable import HostedParityApp

final class HostedParityTests: XCTestCase {
    @MainActor
    func testHostedEnvironmentParityProbe() throws {
        let callback = XCTestExpectation(description: "main queue callback")
        DispatchQueue.main.async { callback.fulfill() }
        XCTAssertEqual(XCTWaiter.wait(for: [callback], timeout: 5), .completed)

        // 1. Data container & home directory check
        let homeDir = NSHomeDirectory()
        let docsURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        let docsPath = docsURL?.path ?? ""
        let homeInAppDataContainer = homeDir.contains("/Containers/Data/Application/")
        let docsInAppDataContainer = docsPath.contains("/Containers/Data/Application/")
        let mainBundleId = Bundle.main.bundleIdentifier ?? ""

        // Verify writable documents directory
        var docsWritable = false
        if let docsURL {
            try? FileManager.default.createDirectory(at: docsURL, withIntermediateDirectories: true)
            let probeFile = docsURL.appendingPathComponent("parity-probe-\(UUID().uuidString).txt")
            do {
                try "ok".write(to: probeFile, atomically: true, encoding: .utf8)
                let back = try String(contentsOf: probeFile, encoding: .utf8)
                docsWritable = (back == "ok")
                try? FileManager.default.removeItem(at: probeFile)
            } catch {
                docsWritable = false
            }
        }

        // 2. Foreground scene & key window check
        let app = UIApplication.shared
        let appState = app.applicationState.rawValue // 0=active, 1=inactive, 2=background
        let didFinishLaunchingCount = AppDelegate.didFinishLaunchingCount
        let connectedScenesCount = app.connectedScenes.count
        let windowScenes = app.connectedScenes.compactMap { $0 as? UIWindowScene }
        let foregroundActiveSceneCount = windowScenes.filter { $0.activationState == .foregroundActive }.count
        let hasKeyWindow = windowScenes.flatMap(\.windows).contains { $0.isKeyWindow }
            || app.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .contains { $0.keyWindow != nil }

        // 3. Core Data SQLite store inside app container
        var coreDataSqliteOk = false
        var coreDataError = ""
        do {
            let model = NSManagedObjectModel()
            let entity = NSEntityDescription()
            entity.name = "Note"
            entity.managedObjectClassName = NSStringFromClass(NSManagedObject.self)
            let titleAttr = NSAttributeDescription()
            titleAttr.name = "title"
            titleAttr.attributeType = .stringAttributeType
            titleAttr.isOptional = false
            entity.properties = [titleAttr]
            model.entities = [entity]

            let coordinator = NSPersistentStoreCoordinator(managedObjectModel: model)
            let storeDir = (docsURL ?? FileManager.default.temporaryDirectory)
                .appendingPathComponent("CoreDataParity-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: storeDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: storeDir) }
            let storeURL = storeDir.appendingPathComponent("Parity.sqlite")
            _ = try coordinator.addPersistentStore(
                ofType: NSSQLiteStoreType,
                configurationName: nil,
                at: storeURL,
                options: nil
            )
            let ctx = NSManagedObjectContext(concurrencyType: .mainQueueConcurrencyType)
            ctx.persistentStoreCoordinator = coordinator
            let obj = NSEntityDescription.insertNewObject(forEntityName: "Note", into: ctx)
            obj.setValue("hello-coredata", forKey: "title")
            try ctx.save()

            let req = NSFetchRequest<NSManagedObject>(entityName: "Note")
            let rows = try ctx.fetch(req)
            coreDataSqliteOk = rows.count == 1 && (rows.first?.value(forKey: "title") as? String) == "hello-coredata"
        } catch {
            coreDataError = "\(error)"
        }

        // 4. Keychain roundtrip (SecItemAdd / SecItemCopyMatching / SecItemDelete)
        let service = "dev.xcloom.fixture.HostedParityApp.probe"
        let account = "parity-\(UUID().uuidString)"
        let secretData = Data("parity-secret".utf8)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(baseQuery as CFDictionary)
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = secretData
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        var fetchStatus: OSStatus = errSecItemNotFound
        var keychainRoundtripOk = false
        if addStatus == errSecSuccess {
            var fetchQuery = baseQuery
            fetchQuery[kSecReturnData as String] = true
            fetchQuery[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            fetchStatus = SecItemCopyMatching(fetchQuery as CFDictionary, &item)
            if fetchStatus == errSecSuccess, let data = item as? Data {
                keychainRoundtripOk = (data == secretData)
            }
            SecItemDelete(baseQuery as CFDictionary)
        }

        let report: [String: Any] = [
            "main_bundle_id": mainBundleId,
            "home_in_app_data_container": homeInAppDataContainer,
            "docs_in_app_data_container": docsInAppDataContainer,
            "docs_writable": docsWritable,
            "app_state": appState,
            "did_finish_launching_count": didFinishLaunchingCount,
            "connected_scenes_count": connectedScenesCount,
            "foreground_active_scene_count": foregroundActiveSceneCount,
            "has_key_window": hasKeyWindow,
            "core_data_sqlite_ok": coreDataSqliteOk,
            "core_data_error": coreDataError,
            "keychain_add_status": Int(addStatus),
            "keychain_fetch_status": Int(fetchStatus),
            "keychain_roundtrip_ok": keychainRoundtripOk,
        ]
        let jsonData = try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
        let jsonStr = String(decoding: jsonData, as: UTF8.self)
        // Emit via NSLog and stdout so both `xcodebuild test` and `simctl spawn` capture it.
        print("HOSTED_PARITY_JSON=\(jsonStr)")
        fflush(stdout)
        NSLog("HOSTED_PARITY_JSON=%@", jsonStr)

        XCTAssertEqual(mainBundleId, "dev.xcloom.fixture.HostedParityApp")
        XCTAssertTrue(docsWritable, "Documents directory must be writable")
        XCTAssertTrue(coreDataSqliteOk, "Core Data SQLite roundtrip failed: \(coreDataError)")
    }
}
