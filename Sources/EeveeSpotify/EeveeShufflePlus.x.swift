import Foundation
import ObjectiveC

//
//  EeveeShufflePlus.x.swift
//  Shuffle+ (Fisher-Yates) pour Spotify iOS — port Spicetify Shuffle+
//
//  Hooking 100% dynamique : scanne le runtime au lancement, trouve les
//  classes de shuffle, swizzle les méthodes sans-args qui retournent un
//  objet, et permuter le tableau retourné avec Fisher-Yates.
//
//  Activation : appelé depuis EeveeSpotify.init() (voir instructions).
//  Toggle     : UserDefaults "eeveeShufflePlusEnabled" (défaut : ON)
//  Trace      : variable d'env EEVEE_SHUFFLE_TRACE=1 (logs de debug)
//

// MARK: - Config

private func envFlag(_ name: String) -> Bool {
    guard let v = getenv(name) else { return false }
    let s = String(cString: v)
    return s == "1" || s.lowercased() == "true" || s.lowercased() == "yes"
}

private let traceShufflePlus = envFlag("EEVEE_SHUFFLE_TRACE")

private let shufflePlusKey = "eeveeShufflePlusEnabled"

private func shufflePlusEnabled() -> Bool {
    // Opt-out : activé par défaut tant que la clé n'existe pas
    guard UserDefaults.standard.object(forKey: shufflePlusKey) != nil else { return true }
    return UserDefaults.standard.bool(forKey: shufflePlusKey)
}

// MARK: - Fisher-Yates (algorithme de Spicetify Shuffle+)

private func fisherYatesShuffle<T>(_ array: [T]) -> [T] {
    var a = array
    var i = a.count - 1
    while i > 0 {
        let j = Int(arc4random_uniform(UInt32(i + 1)))
        if i != j { a.swapAt(i, j) }
        i -= 1
    }
    return a
}

// MARK: - Filtre d'éligibilité (anti-faux-positifs)

private func looksLikeTrackList(_ obj: Any?) -> Bool {
    guard let arr = obj as? [Any], !arr.isEmpty else { return false }
    guard let first = arr.first else { return false }

    // Cas 1 : tableau de strings URI ("spotify:track:...", "spotify:album:...")
    if let s = first as? String {
        return s.hasPrefix("spotify:") || s.hasPrefix("spotify://")
    }

    // Cas 2 : tableau d'objets track (SPTPlayerTrack, etc.)
    if let o = first as? NSObject {
        for sel in ["uri", "canonicalUri", "resourceId", "trackUri", "originalUri"] {
            if o.responds(to: Selector(sel)) { return true }
        }
    }
    return false
}

private func shuffleIfEligible(_ result: Any?, context: String) -> Any? {
    guard shufflePlusEnabled() else { return result }
    guard looksLikeTrackList(result) else { return result }
    guard let arr = result as? [Any] else { return result }

    let shuffled = fisherYatesShuffle(arr)
    if traceShufflePlus {
        NSLog("[SHUFFLE+] %@ → permuté (%d pistes)", context, arr.count)
    }
    return shuffled as NSArray
}

// MARK: - Moteur de swizzle dynamique

private var swizzledSelectors = Set<String>()
private let swizzleLock = NSLock()

private func swizzleMethods(on cls: AnyClass, label: String) {
    var count: UInt32 = 0
    guard let methods = class_copyMethodList(cls, &count) else { return }

    for i in 0..<Int(count) {
        let m = methods[i]
        let sel = method_getName(m)
        let selName = NSStringFromSelector(sel)

        // On ne prend que les méthodes dont le nom évoque le shuffle
        guard selName.lowercased().contains("shuffl") else { continue }

        // Encodage "@@..." = retourne un objet, SANS argument.
        // (le block imp_implementationWithBlock ne capture que `self`,
        //  donc on exige des méthodes sans paramètre)
        let enc = method_getTypeEncoding(m).map { String(cString: $0) } ?? ""
        guard enc.hasPrefix("@@") else { continue }

        guard let origIMP = method_getImplementation(m) else { continue }

        let capturedSel = sel
        let capturedLabel = label

        let newIMP = imp_implementationWithBlock({ (target: AnyObject) -> Any? in
            let origFn = unsafeBitCast(
                origIMP,
                to: (@convention(c) (AnyObject, Selector) -> Any?).self
            )
            let result = origFn(target, capturedSel)
            return shuffleIfEligible(result, context: "\(capturedLabel).\(capturedSel)")
        })

        swizzleLock.lock()
        let key = "\(label).\(selName)"
        let alreadyDone = swizzledSelectors.contains(key)
        swizzledSelectors.insert(key)
        swizzleLock.unlock()

        guard !alreadyDone else { continue }
        method_setImplementation(m, newIMP)

        if traceShufflePlus {
            NSLog("[SHUFFLE+] swizzlé: -[%@ %@] (enc=%@)", label, selName, enc)
        }
    }
    free(methods)
}

// MARK: - Découverte des classes

// Suffixes des classes de shuffle connues (Spotify 9.x, d'après les probes
// du repo EeveeSpotifyReincarnated) + l'ancienne classe free-tier pré-2021.
private let shuffleClassSuffixes: [String] = [
    ".QueueTrackShuffledList",
    ".ShuffleManagerImpl",
    ".MixingShuffleHandlerImpl",
    ".ShuffledListEffectHandler",
    ".ReshuffleEffectHandler",
    ".LikedTrackCloudShuffle",
    ".SmartShuffleHandlerImplementation",
    ".FreeSmartShuffleServiceImplementation",
    ".ShuffleControllerImpl",
    ".ContextualShuffleService",
    ".ShuffleElementServiceImpl",
    "SPTFreeTierPlaylistTrackShuffler",          // legacy (TrueShuffle 2019)
]

private func scanAndSwizzle() {
    // objc_getClassList avec buffer brut (comme les probes du repo :
    // objc_copyClassList crash sur iOS 26 à cause de __NSGenericDeallocHandler)
    let total = objc_getClassList(nil, 0)
    guard total > 0 else { return }
    let buf = UnsafeMutablePointer<AnyClass?>.allocate(capacity: Int(total))
    defer { buf.deallocate() }
    let cn = objc_getClassList(AutoreleasingUnsafeMutablePointer(buf), total)

    for i in 0..<Int(cn) {
        guard let raw = buf[i] else { continue }
        let nm = String(cString: class_getName(raw))
        guard let hit = shuffleClassSuffixes.first(where: { nm.hasSuffix($0) }) else { continue }

        if traceShufflePlus {
            NSLog("[SHUFFLE+] classe trouvée: %@ (via suffixe %@)", nm, hit)
        }
        swizzleMethods(on: raw, label: nm)
    }

    if traceShufflePlus {
        NSLog("[SHUFFLE+] scan terminé — %d méthode(s) swizzlée(s)", swizzledSelectors.count)
    }
}

// MARK: - Entry point

func activateEeveeShufflePlus() {
    guard shufflePlusEnabled() else {
        if traceShufflePlus { NSLog("[SHUFFLE+] désactivé (UserDefaults)") }
        return
    }
    if traceShufflePlus { NSLog("[SHUFFLE+] activation…") }
    scanAndSwizzle()
}
