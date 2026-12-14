import Foundation
import ObjectiveC.runtime

//
//  EeveeShufflePlus.x.swift
//  Vrai Shuffle+ (Fisher-Yates cryptographique) pour Spotify iOS 9.1.x+
//
//  Architecture vérifiée sur Spotify 9.1.88 (Mach-O + schémas Protobuf Esperanto) :
//  1. Hook les deux transports Esperanto universels utilisés par Swift ET ObjC :
//       - SPTEsperantoTransportBridgeImpl
//       - SPTEsperantoCosmosTransport
//     via method_exchangeImplementations + @objc protocol (100% PAC/ARM64e/ARC-safe,
//     sans unsafeBitCast d'IMP).
//  2. Couche Play/PreparePlay (pré-shuffle immédiat) :
//     Si ContextPlayer.Play ou PreparePlay contient des pages de pistes inline et que
//     le shuffle est actif, permute directement les pistes avec Fisher-Yates (tout en
//     conservant en tête une piste explicitement ciblée par skip_to).
//  3. Couche ContextPlayer Queue (fonctionne pour TOUTES les playlists, Titres likés,
//     albums, artistes, PlaylistPlayService C++ et bouton Shuffle ON/OFF) :
//     - Observe le flux ContextPlayer.GetState ainsi que SetShufflingContext / SetOptions /
//       Play / PlaylistPlayService.Play.
//     - Quand shuffle est actif sur une nouvelle session/contexte ou vient d'être activé,
//       récupère la file complète via ContextPlayer.GetState (cap 1000 pistes, avec
//       fallback automatique sur ContextPlayer.GetQueue), sépare proprement :
//         • pistes ajoutées manuellement en file d'attente (provider == "queue") → préservées en tête
//         • pistes du contexte (provider == "context") → mélangées par Fisher-Yates
//         • délimiteurs / autoplay / pubs → préservés en fin
//       puis applique le nouvel ordre via ContextPlayer.SetQueue.
//
//  Activation : activateEeveeShufflePlus() dans EeveeSpotify.init() (déjà en place dans Tweak.x.swift)
//  Toggle     : UserDefaults.standard "eeveeShufflePlusEnabled" (défaut : ON)
//  Logs       : filtrer "[Shuffle+]" dans idevicesyslog (détail étendu si EEVEE_SHUFFLE_TRACE=1)
//

// MARK: - Config & Logging

private let shufflePlusDefaultsKey = "eeveeShufflePlusEnabled"
private let contextPlayerService = "spotify.player.esperanto.proto.ContextPlayer"
private let playlistPlayService = "spotify.playlist_esperanto.proto.PlaylistPlayService"

private let verboseTrace: Bool = {
    guard let v = getenv("EEVEE_SHUFFLE_TRACE") else { return false }
    let s = String(cString: v).lowercased()
    return s == "1" || s == "true" || s == "yes"
}()

private func shufflePlusEnabled() -> Bool {
    guard UserDefaults.standard.object(forKey: shufflePlusDefaultsKey) != nil else { return true }
    return UserDefaults.standard.bool(forKey: shufflePlusDefaultsKey)
}

private func spLog(_ msg: String) {
    NSLog("[EeveeSpotify][Shuffle+] %@", msg)
}

private func spTrace(_ msg: String) {
    if verboseTrace {
        NSLog("[EeveeSpotify][Shuffle+][TRACE] %@", msg)
    }
}

// MARK: - Fisher-Yates (unbiased SystemRandomNumberGenerator / SecRandomCopyBytes)

private func fisherYatesShuffle<T>(_ items: [T]) -> [T] {
    guard items.count > 1 else { return items }
    var a = items
    var rng = SystemRandomNumberGenerator()
    var i = a.count - 1
    while i > 0 {
        let j = Int.random(in: 0...i, using: &rng)
        if i != j {
            a.swapAt(i, j)
        }
        i -= 1
    }
    return a
}

// MARK: - Minimal Wire-Exact Protobuf Reader / Writer (zero external dependencies)

private enum PBWire {
    case varint(UInt64)
    case fixed64(Data)
    case lengthDelimited(Data)
    case fixed32(Data)
}

private struct PBField {
    let number: UInt32
    let value: PBWire
}

private enum ProtobufCodec {
    static func readVarint(_ bytes: [UInt8], offset: inout Int) -> UInt64? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        while offset < bytes.count {
            let b = bytes[offset]
            offset += 1
            result |= UInt64(b & 0x7F) << shift
            if (b & 0x80) == 0 {
                return result
            }
            shift += 7
            if shift >= 64 { return nil }
        }
        return nil
    }

    static func decode(_ data: Data) -> [PBField]? {
        let bytes = [UInt8](data)
        var offset = 0
        var fields: [PBField] = []
        while offset < bytes.count {
            guard let tag = readVarint(bytes, offset: &offset), tag > 0 else { return nil }
            let fieldNumber = UInt32(tag >> 3)
            let wireType = UInt32(tag & 0x07)
            switch wireType {
            case 0:
                guard let v = readVarint(bytes, offset: &offset) else { return nil }
                fields.append(PBField(number: fieldNumber, value: .varint(v)))
            case 1:
                guard offset + 8 <= bytes.count else { return nil }
                let d = Data(bytes[offset..<(offset + 8)])
                offset += 8
                fields.append(PBField(number: fieldNumber, value: .fixed64(d)))
            case 2:
                guard let lenU64 = readVarint(bytes, offset: &offset) else { return nil }
                let len = Int(lenU64)
                guard len >= 0, offset + len <= bytes.count else { return nil }
                let d = Data(bytes[offset..<(offset + len)])
                offset += len
                fields.append(PBField(number: fieldNumber, value: .lengthDelimited(d)))
            case 5:
                guard offset + 4 <= bytes.count else { return nil }
                let d = Data(bytes[offset..<(offset + 4)])
                offset += 4
                fields.append(PBField(number: fieldNumber, value: .fixed32(d)))
            default:
                return nil
            }
        }
        return fields
    }

    static func appendVarint(_ value: UInt64, to out: inout Data) {
        var v = value
        while true {
            var b = UInt8(v & 0x7F)
            v >>= 7
            if v != 0 {
                b |= 0x80
                out.append(b)
            } else {
                out.append(b)
                break
            }
        }
    }

    static func appendTag(field: UInt32, wireType: UInt32, to out: inout Data) {
        appendVarint((UInt64(field) << 3) | UInt64(wireType), to: &out)
    }

    static func appendVarintField(_ field: UInt32, value: UInt64, to out: inout Data) {
        appendTag(field: field, wireType: 0, to: &out)
        appendVarint(value, to: &out)
    }

    static func appendBytesField(_ field: UInt32, data: Data, to out: inout Data) {
        appendTag(field: field, wireType: 2, to: &out)
        appendVarint(UInt64(data.count), to: &out)
        out.append(data)
    }

    static func encode(_ fields: [PBField]) -> Data {
        var out = Data()
        for f in fields {
            switch f.value {
            case .varint(let v):
                appendVarintField(f.number, value: v, to: &out)
            case .fixed64(let d):
                appendTag(field: f.number, wireType: 1, to: &out)
                out.append(d)
            case .lengthDelimited(let d):
                appendBytesField(f.number, data: d, to: &out)
            case .fixed32(let d):
                appendTag(field: f.number, wireType: 5, to: &out)
                out.append(d)
            }
        }
        return out
    }

    // Helpers
    static func firstString(_ fields: [PBField], number: UInt32) -> String? {
        for f in fields where f.number == number {
            if case .lengthDelimited(let d) = f.value {
                return String(data: d, encoding: .utf8)
            }
        }
        return nil
    }

    static func firstVarint(_ fields: [PBField], number: UInt32) -> UInt64? {
        for f in fields where f.number == number {
            if case .varint(let v) = f.value { return v }
        }
        return nil
    }

    static func firstBytes(_ fields: [PBField], number: UInt32) -> Data? {
        for f in fields where f.number == number {
            if case .lengthDelimited(let d) = f.value { return d }
        }
        return nil
    }

    static func allBytes(_ fields: [PBField], number: UInt32) -> [Data] {
        var res: [Data] = []
        for f in fields where f.number == number {
            if case .lengthDelimited(let d) = f.value { res.append(d) }
        }
        return res
    }
}

// MARK: - Spotify 9.1.88 Esperanto Protobuf Helpers (field numbers verified from binary)

private struct ParsedStateSummary {
    let contextURI: String
    let sessionID: String
    let trackURI: String
    let isShuffling: Bool
    let queueRevision: UInt64
    let prevTracks: [Data]
    let nextTracks: [Data]
}

private struct ParsedQueueSnapshot {
    let queueRevision: UInt64
    let prevTracks: [Data]
    let nextTracks: [Data]
}

private struct TrackInspection {
    let uri: String
    let uid: String
    let provider: String
    let isQueued: Bool
    let isRecommendation: Bool
    let isAdOrDelimiter: Bool
}

private enum EsperantoProto {
    // es_optional.proto: OptionalInt64 { int64 value = 1; }
    static func makeOptionalInt64(_ v: Int64) -> Data {
        var d = Data()
        ProtobufCodec.appendVarintField(1, value: UInt64(bitPattern: v), to: &d)
        return d
    }

    // es_get_state_request.proto:
    //   OptionalInt64 prev_tracks_cap = 1;
    //   OptionalInt64 next_tracks_cap = 2;
    static func makeGetStateRequest(prevCap: Int64, nextCap: Int64) -> Data {
        var d = Data()
        ProtobufCodec.appendBytesField(1, data: makeOptionalInt64(prevCap), to: &d)
        ProtobufCodec.appendBytesField(2, data: makeOptionalInt64(nextCap), to: &d)
        return d
    }

    // es_set_queue_request.proto:
    //   repeated ProvidedTrack next_tracks = 1;
    //   repeated ProvidedTrack prev_tracks = 2;
    //   optional uint64 queue_revision = 3;
    //   optional CommandOptions options = 4; // { bool override_restrictions = 1; bool system_initiated = 3; }
    static func makeSetQueueRequest(nextTracks: [Data], prevTracks: [Data], queueRevision: UInt64) -> Data {
        var d = Data()
        for t in nextTracks {
            ProtobufCodec.appendBytesField(1, data: t, to: &d)
        }
        for t in prevTracks {
            ProtobufCodec.appendBytesField(2, data: t, to: &d)
        }
        ProtobufCodec.appendVarintField(3, value: queueRevision, to: &d)

        var cmdOpts = Data()
        ProtobufCodec.appendVarintField(1, value: 1, to: &cmdOpts) // override_restrictions = true
        ProtobufCodec.appendVarintField(3, value: 1, to: &cmdOpts) // system_initiated = true
        ProtobufCodec.appendBytesField(4, data: cmdOpts, to: &d)
        return d
    }

    // es_context_player_state.proto:
    //   string context_uri = 2;
    //   ProvidedTrack track = 7;
    //   ContextPlayerOptions options = 17; // { bool shuffling_context = 1; }
    //   repeated ProvidedTrack prev_tracks = 20;
    //   repeated ProvidedTrack next_tracks = 21;
    //   string session_id = 24;
    //   uint64 queue_revision = 25;
    static func parseState(_ data: Data) -> ParsedStateSummary? {
        guard let fields = ProtobufCodec.decode(data) else { return nil }
        let contextURI = ProtobufCodec.firstString(fields, number: 2) ?? ""
        let sessionID = ProtobufCodec.firstString(fields, number: 24) ?? ""
        let queueRevision = ProtobufCodec.firstVarint(fields, number: 25) ?? 0

        var isShuffling = false
        if let optsData = ProtobufCodec.firstBytes(fields, number: 17),
           let optsFields = ProtobufCodec.decode(optsData) {
            isShuffling = (ProtobufCodec.firstVarint(optsFields, number: 1) ?? 0) != 0
        }

        var trackURI = ""
        if let trackData = ProtobufCodec.firstBytes(fields, number: 7) {
            trackURI = inspectProvidedTrack(trackData).uri
        }

        let prevTracks = ProtobufCodec.allBytes(fields, number: 20)
        let nextTracks = ProtobufCodec.allBytes(fields, number: 21)

        return ParsedStateSummary(
            contextURI: contextURI,
            sessionID: sessionID,
            trackURI: trackURI,
            isShuffling: isShuffling,
            queueRevision: queueRevision,
            prevTracks: prevTracks,
            nextTracks: nextTracks
        )
    }

    // es_queue.proto:
    //   uint64 queue_revision = 1;
    //   ProvidedTrack track = 2;
    //   repeated ProvidedTrack next_tracks = 3;
    //   repeated ProvidedTrack prev_tracks = 4;
    static func parseQueue(_ data: Data) -> ParsedQueueSnapshot? {
        guard let fields = ProtobufCodec.decode(data) else { return nil }
        let rev = ProtobufCodec.firstVarint(fields, number: 1) ?? 0
        let nextTracks = ProtobufCodec.allBytes(fields, number: 3)
        let prevTracks = ProtobufCodec.allBytes(fields, number: 4)
        return ParsedQueueSnapshot(queueRevision: rev, prevTracks: prevTracks, nextTracks: nextTracks)
    }

    // es_provided_track.proto:
    //   ContextTrack context_track = 1; // { string uri = 1; string uid = 2; repeated MetadataEntry metadata = 3; }
    //   string provider = 4;
    static func inspectProvidedTrack(_ data: Data) -> TrackInspection {
        guard let fields = ProtobufCodec.decode(data) else {
            return TrackInspection(uri: "", uid: "", provider: "", isQueued: false, isRecommendation: false, isAdOrDelimiter: false)
        }
        let provider = (ProtobufCodec.firstString(fields, number: 4) ?? "").lowercased()
        var uri = ""
        var uid = ""
        var isQueued = (provider == "queue")
        var isRec = false
        var isAd = (provider == "ad" || provider == "ads")

        if let ctData = ProtobufCodec.firstBytes(fields, number: 1),
           let ctFields = ProtobufCodec.decode(ctData) {
            uri = ProtobufCodec.firstString(ctFields, number: 1) ?? ""
            uid = ProtobufCodec.firstString(ctFields, number: 2) ?? ""
            for entryData in ProtobufCodec.allBytes(ctFields, number: 3) {
                if let kv = ProtobufCodec.decode(entryData),
                   let k = ProtobufCodec.firstString(kv, number: 1),
                   let v = ProtobufCodec.firstString(kv, number: 2) {
                    if k == "is_queued" && v == "true" { isQueued = true }
                    if (k == "is_recommendation" || k == "context_player_recommendation") && v == "true" { isRec = true }
                    if k == "is_advertisement" && v == "true" { isAd = true }
                }
            }
        }

        let lowerURI = uri.lowercased()
        let isDelimiter = lowerURI == "spotify:delimiter"
            || lowerURI.hasPrefix("spotify:ad:")
            || lowerURI.hasPrefix("spotify:meta:")
            || isAd

        return TrackInspection(
            uri: uri,
            uid: uid,
            provider: provider,
            isQueued: isQueued,
            isRecommendation: isRec,
            isAdOrDelimiter: isDelimiter
        )
    }

    // es_response_with_reasons.proto:
    //   Error error = 1;
    //   string reasons = 2;
    static func parseResponseWithReasons(_ data: Data) -> (error: UInt64, reasons: String) {
        guard let fields = ProtobufCodec.decode(data) else { return (0, "") }
        let err = ProtobufCodec.firstVarint(fields, number: 1) ?? 0
        let reasons = ProtobufCodec.firstString(fields, number: 2) ?? ""
        return (err, reasons)
    }

    // es_set_shuffling_context.proto: { bool shuffling_context = 1; }
    static func parseSetShufflingContext(_ data: Data) -> Bool? {
        guard let fields = ProtobufCodec.decode(data) else { return nil }
        return (ProtobufCodec.firstVarint(fields, number: 1) ?? 0) != 0
    }

    // es_set_options.proto: { OptionalBoolean shuffling_context = 3; }
    static func parseSetOptionsShuffling(_ data: Data) -> Bool? {
        guard let fields = ProtobufCodec.decode(data),
              let optData = ProtobufCodec.firstBytes(fields, number: 3),
              let optFields = ProtobufCodec.decode(optData) else { return nil }
        return (ProtobufCodec.firstVarint(optFields, number: 1) ?? 0) != 0
    }

    // es_play.proto / es_prepare_play.proto:
    // Inline pre-shuffle if Context.pages actually contain ContextTracks.
    static func maybeShufflePlayPayload(_ data: Data, isPlayRequest: Bool, currentlyShuffling: Bool) -> (Data, Int)? {
        guard let topFields = ProtobufCodec.decode(data) else { return nil }

        if isPlayRequest {
            guard let prepData = ProtobufCodec.firstBytes(topFields, number: 1),
                  let (newPrep, count) = shufflePreparePlayRequest(prepData, currentlyShuffling: currentlyShuffling) else {
                return nil
            }
            var replaced = false
            let newTop: [PBField] = topFields.map { f in
                if !replaced && f.number == 1 {
                    replaced = true
                    return PBField(number: 1, value: .lengthDelimited(newPrep))
                }
                return f
            }
            return (ProtobufCodec.encode(newTop), count)
        } else {
            return shufflePreparePlayRequest(data, currentlyShuffling: currentlyShuffling)
        }
    }

    private static func shufflePreparePlayRequest(_ data: Data, currentlyShuffling: Bool) -> (Data, Int)? {
        guard let prepFields = ProtobufCodec.decode(data),
              let ctxData = ProtobufCodec.firstBytes(prepFields, number: 1),
              let ctxFields = ProtobufCodec.decode(ctxData) else {
            return nil
        }

        let contextURI = ProtobufCodec.firstString(ctxFields, number: 3) ?? ""
        if isExcludedContext(contextURI) { return nil }

        // Check PreparePlayOptions (field 2) -> player_options_override (7) -> shuffling_context (1) -> value (1)
        var wantsShuffle = currentlyShuffling
        var skipTrackURI: String?
        var skipTrackUID: String?
        if let optsData = ProtobufCodec.firstBytes(prepFields, number: 2),
           let optsFields = ProtobufCodec.decode(optsData) {
            if let ovData = ProtobufCodec.firstBytes(optsFields, number: 7),
               let ovFields = ProtobufCodec.decode(ovData),
               let shData = ProtobufCodec.firstBytes(ovFields, number: 1),
               let shFields = ProtobufCodec.decode(shData) {
                wantsShuffle = (ProtobufCodec.firstVarint(shFields, number: 1) ?? 0) != 0
            }
            if let skipData = ProtobufCodec.firstBytes(optsFields, number: 3),
               let skipFields = ProtobufCodec.decode(skipData) {
                skipTrackUID = ProtobufCodec.firstString(skipFields, number: 3)
                skipTrackURI = ProtobufCodec.firstString(skipFields, number: 4)
            }
        }
        guard wantsShuffle else { return nil }

        // Collect all ContextTracks across Context.pages (field 1) -> ContextPage.tracks (field 1)
        let pageBlobs = ProtobufCodec.allBytes(ctxFields, number: 1)
        guard !pageBlobs.isEmpty else { return nil }

        var pageFieldLists: [[PBField]] = []
        var pageTrackCounts: [Int] = []
        var allTracks: [Data] = []

        for pb in pageBlobs {
            guard let pf = ProtobufCodec.decode(pb) else { return nil }
            let tracks = ProtobufCodec.allBytes(pf, number: 1)
            pageFieldLists.append(pf)
            pageTrackCounts.append(tracks.count)
            allTracks.append(contentsOf: tracks)
        }
        guard allTracks.count >= 3 else { return nil }

        // Keep explicitly targeted skipTo track first if present
        var pinned: Data?
        var toShuffle: [Data] = []
        for t in allTracks {
            if pinned == nil, (skipTrackUID != nil || skipTrackURI != nil),
               let tf = ProtobufCodec.decode(t) {
                let uri = ProtobufCodec.firstString(tf, number: 1)
                let uid = ProtobufCodec.firstString(tf, number: 2)
                if (skipTrackUID != nil && uid == skipTrackUID) || (skipTrackURI != nil && uri == skipTrackURI) {
                    pinned = t
                    continue
                }
            }
            toShuffle.append(t)
        }

        var shuffled = fisherYatesShuffle(toShuffle)
        if let p = pinned {
            shuffled.insert(p, at: 0)
        }

        // Write shuffled tracks back across the original page sizes
        var cursor = 0
        var rebuiltPages: [Data] = []
        for (idx, pf) in pageFieldLists.enumerated() {
            let count = pageTrackCounts[idx]
            let end = min(cursor + count, shuffled.count)
            var orderedPF: [PBField] = []
            if cursor < end {
                for k in cursor..<end {
                    orderedPF.append(PBField(number: 1, value: .lengthDelimited(shuffled[k])))
                }
                cursor = end
            }
            orderedPF.append(contentsOf: pf.filter { $0.number != 1 })
            rebuiltPages.append(ProtobufCodec.encode(orderedPF))
        }

        var pageIdx = 0
        let newCtxFields: [PBField] = ctxFields.map { f in
            if f.number == 1 && pageIdx < rebuiltPages.count {
                let d = rebuiltPages[pageIdx]
                pageIdx += 1
                return PBField(number: 1, value: .lengthDelimited(d))
            }
            return f
        }
        let newCtxData = ProtobufCodec.encode(newCtxFields)

        var replacedCtx = false
        let newPrepFields: [PBField] = prepFields.map { f in
            if !replacedCtx && f.number == 1 {
                replacedCtx = true
                return PBField(number: 1, value: .lengthDelimited(newCtxData))
            }
            return f
        }
        return (ProtobufCodec.encode(newPrepFields), shuffled.count)
    }
}

private func isExcludedContext(_ uri: String) -> Bool {
    let u = uri.lowercased()
    return u.hasPrefix("spotify:show:")
        || u.hasPrefix("spotify:episode:")
        || u.hasPrefix("spotify:audiobook:")
        || u.hasPrefix("spotify:ad:")
}

// MARK: - Native ObjC Protocol for PAC-Safe, ARC-Safe Dispatch to Original Transport Methods

@objc private protocol ShufflePlusTransportSPI {
    @objc(eevee_sp_callSingle:method:payload:onResponse:)
    func origCallSingle(
        _ service: NSString?,
        method: NSString?,
        payload: NSData?,
        onResponse: Any?
    ) -> AnyObject?

    @objc(eevee_sp_callStream:method:payload:onResponse:)
    func origCallStream(
        _ service: NSString?,
        method: NSString?,
        payload: NSData?,
        onResponse: Any?
    ) -> AnyObject?
}

// MARK: - Core Shuffle+ Engine

private final class ShufflePlusEngine {
    static let shared = ShufflePlusEngine()

    private let queue = DispatchQueue(label: "com.eevee.shuffleplus.engine")
    private weak var transport: AnyObject?

    // Retain SPTEsperantoLifetimeImpl instances until their RPC callback finishes
    // (SPTEsperantoLifetimeImpl.dealloc automatically calls [self cancel]!).
    private var activeLifetimes: [UUID: AnyObject] = [:]
    private var handledStreams = Set<UUID>()

    private var lastIsShuffling: Bool = false
    private var lastContextURI: String = ""
    private var lastSessionID: String = ""
    private var lastShuffledKey: String = ""
    private var shuffleGeneration: UInt64 = 0
    private var pendingWorkItem: DispatchWorkItem?
    private var inFlight: Bool = false

    func registerTransport(_ obj: AnyObject) {
        queue.async {
            self.transport = obj
        }
    }

    func isCurrentlyShufflingSync() -> Bool {
        return queue.sync { self.lastIsShuffling }
    }

    func onExplicitShuffleTrigger(reason: String, transport obj: AnyObject) {
        queue.async {
            self.transport = obj
            self.shuffleGeneration &+= 1
            self.lastShuffledKey = ""
            spTrace("Explicit trigger (\(reason)) -> gen=\(self.shuffleGeneration)")
            self.scheduleShuffle(delay: 0.35, reason: reason, retryCount: 0, useGetQueueFallback: false)
        }
    }

    func onExplicitShuffleOff() {
        queue.async {
            self.lastIsShuffling = false
            self.lastShuffledKey = ""
            self.pendingWorkItem?.cancel()
            self.pendingWorkItem = nil
        }
    }

    func onContextPlayerState(_ stateData: Data, transport obj: AnyObject) {
        guard shufflePlusEnabled() else { return }
        guard let state = EsperantoProto.parseState(stateData) else { return }

        queue.async {
            self.transport = obj
            let wasShuffling = self.lastIsShuffling
            self.lastIsShuffling = state.isShuffling
            if !state.contextURI.isEmpty { self.lastContextURI = state.contextURI }
            if !state.sessionID.isEmpty { self.lastSessionID = state.sessionID }

            guard state.isShuffling else {
                if wasShuffling {
                    self.lastShuffledKey = ""
                    self.pendingWorkItem?.cancel()
                    self.pendingWorkItem = nil
                }
                return
            }

            if isExcludedContext(state.contextURI) || isExcludedContext(state.trackURI) {
                return
            }

            // Key identifies the playback context session; we do NOT include queue_revision
            // so our own SetQueue update will NOT re-trigger an infinite loop.
            let sessionKey = "\(state.sessionID)|\(state.contextURI)|\(self.shuffleGeneration)"

            if !wasShuffling {
                // Transitioned OFF -> ON
                self.shuffleGeneration &+= 1
                self.lastShuffledKey = ""
                spTrace("State shuffle OFF->ON for \(state.contextURI)")
                self.scheduleShuffle(delay: 0.25, reason: "state_toggle_on", retryCount: 0, useGetQueueFallback: false)
                return
            }

            if sessionKey != self.lastShuffledKey && !state.contextURI.isEmpty {
                spTrace("New shuffled context/session: \(state.contextURI) (sid=\(state.sessionID))")
                self.scheduleShuffle(delay: 0.35, reason: "new_context", retryCount: 0, useGetQueueFallback: false)
            }
        }
    }

    private func scheduleShuffle(delay: TimeInterval, reason: String, retryCount: Int, useGetQueueFallback: Bool) {
        pendingWorkItem?.cancel()
        let gen = shuffleGeneration
        let item = DispatchWorkItem { [weak self] in
            self?.runFisherYatesQueueShuffle(expectedGen: gen, reason: reason, retryCount: retryCount, useGetQueueFallback: useGetQueueFallback)
        }
        pendingWorkItem = item
        queue.asyncAfter(deadline: .now() + delay, execute: item)
    }

    private func storeLifetime(_ lifetime: AnyObject?, id: UUID, clearsInFlightOnTimeout: Bool = false) {
        guard let lt = lifetime else {
            if clearsInFlightOnTimeout && !handledStreams.contains(id) {
                inFlight = false
            }
            return
        }
        activeLifetimes[id] = lt
        // Safety cleanup after 10s in case a stream/RPC never answers
        queue.asyncAfter(deadline: .now() + 10.0) { [weak self] in
            guard let self = self else { return }
            let wasStillActive = self.activeLifetimes.removeValue(forKey: id) != nil
            self.handledStreams.remove(id)
            if clearsInFlightOnTimeout && wasStillActive {
                self.inFlight = false
            }
        }
    }

    private func releaseLifetime(_ id: UUID) {
        activeLifetimes.removeValue(forKey: id)
    }

    private func runFisherYatesQueueShuffle(
        expectedGen: UInt64,
        reason: String,
        retryCount: Int,
        useGetQueueFallback: Bool
    ) {
        guard shufflePlusEnabled() else { return }
        guard !inFlight else {
            spTrace("Skipping overlapping shuffle (\(reason))")
            return
        }
        guard let transportObj = transport else { return }
        inFlight = true

        let spi = unsafeBitCast(transportObj, to: ShufflePlusTransportSPI.self)
        let tokenID = UUID()

        let methodName: String = useGetQueueFallback ? "GetQueue" : "GetState"
        let reqPayload: Data = useGetQueueFallback
            ? Data()
            : EsperantoProto.makeGetStateRequest(prevCap: 100, nextCap: 1000)

        let streamBlock: @convention(block) (NSData?) -> ObjCBool = { [weak self] respNSData in
            guard let self = self else { return ObjCBool(false) }
            self.queue.async {
                guard !self.handledStreams.contains(tokenID) else { return }
                self.handledStreams.insert(tokenID)
                self.releaseLifetime(tokenID)

                guard let raw = respNSData as Data? else {
                    self.inFlight = false
                    return
                }

                if useGetQueueFallback {
                    guard let q = EsperantoProto.parseQueue(raw) else {
                        self.inFlight = false
                        return
                    }
                    self.applyFisherYates(
                        contextURI: self.lastContextURI,
                        sessionID: self.lastSessionID,
                        isShuffling: self.lastIsShuffling,
                        queueRevision: q.queueRevision,
                        prevTracks: q.prevTracks,
                        nextTracks: q.nextTracks,
                        expectedGen: expectedGen,
                        reason: reason,
                        retryCount: retryCount,
                        fromGetQueue: true,
                        transportObj: transportObj
                    )
                } else {
                    guard let st = EsperantoProto.parseState(raw) else {
                        self.inFlight = false
                        return
                    }
                    if !st.isShuffling || isExcludedContext(st.contextURI) || isExcludedContext(st.trackURI) {
                        self.inFlight = false
                        return
                    }
                    // If GetState gave fewer than 2 next_tracks, try GetQueue once
                    if st.nextTracks.count < 2 {
                        self.inFlight = false
                        self.scheduleShuffle(delay: 0.2, reason: reason + "_fallback_empty", retryCount: retryCount, useGetQueueFallback: true)
                        return
                    }
                    self.applyFisherYates(
                        contextURI: st.contextURI,
                        sessionID: st.sessionID,
                        isShuffling: st.isShuffling,
                        queueRevision: st.queueRevision,
                        prevTracks: st.prevTracks,
                        nextTracks: st.nextTracks,
                        expectedGen: expectedGen,
                        reason: reason,
                        retryCount: retryCount,
                        fromGetQueue: false,
                        transportObj: transportObj
                    )
                }
            }
            // Return NO to close the one-shot stream immediately after first snapshot
            return ObjCBool(false)
        }

        let lt = spi.origCallStream(
            contextPlayerService as NSString,
            method: methodName as NSString,
            payload: reqPayload as NSData,
            onResponse: streamBlock as Any
        )
        storeLifetime(lt, id: tokenID, clearsInFlightOnTimeout: true)
    }

    private func applyFisherYates(
        contextURI: String,
        sessionID: String,
        isShuffling: Bool,
        queueRevision: UInt64,
        prevTracks: [Data],
        nextTracks: [Data],
        expectedGen: UInt64,
        reason: String,
        retryCount: Int,
        fromGetQueue: Bool,
        transportObj: AnyObject
    ) {
        guard isShuffling else {
            inFlight = false
            return
        }

        // Partition next_tracks cleanly:
        //  1) manualQueue: tracks manually added by user ("provider == queue" / is_queued) -> preserved at front
        //  2) contextTracks: playlist / album / liked songs tracks -> Fisher-Yates shuffled
        //  3) trailingTracks: delimiters, autoplay, ads -> preserved at tail
        var manualQueue: [Data] = []
        var contextTracks: [Data] = []
        var trailingTracks: [Data] = []
        var hitTrailingSection = false

        for blob in nextTracks {
            let info = EsperantoProto.inspectProvidedTrack(blob)
            if info.isQueued {
                manualQueue.append(blob)
            } else if info.isAdOrDelimiter || info.provider == "autoplay" || info.provider == "unavailable" {
                hitTrailingSection = true
                trailingTracks.append(blob)
            } else if hitTrailingSection {
                trailingTracks.append(blob)
            } else if info.uri.lowercased().hasPrefix("spotify:episode:") {
                trailingTracks.append(blob)
            } else {
                contextTracks.append(blob)
            }
        }

        guard contextTracks.count >= 2 else {
            spTrace("Too few context tracks (\(contextTracks.count)) for \(contextURI), skipping")
            if !sessionID.isEmpty && !contextURI.isEmpty {
                lastShuffledKey = "\(sessionID)|\(contextURI)|\(shuffleGeneration)"
            }
            inFlight = false
            return
        }

        let shuffledContext = fisherYatesShuffle(contextTracks)
        var newNextTracks: [Data] = []
        newNextTracks.reserveCapacity(nextTracks.count)
        newNextTracks.append(contentsOf: manualQueue)
        newNextTracks.append(contentsOf: shuffledContext)
        newNextTracks.append(contentsOf: trailingTracks)

        let reqData = EsperantoProto.makeSetQueueRequest(
            nextTracks: newNextTracks,
            prevTracks: prevTracks,
            queueRevision: queueRevision
        )

        let spi = unsafeBitCast(transportObj, to: ShufflePlusTransportSPI.self)
        let setTokenID = UUID()

        let respBlock: @convention(block) (NSData?) -> Void = { [weak self] respNSData in
            guard let self = self else { return }
            self.queue.async {
                self.releaseLifetime(setTokenID)
                self.inFlight = false

                let parsed = (respNSData as Data?).map { EsperantoProto.parseResponseWithReasons($0) } ?? (0, "")
                if parsed.error == 0 {
                    if !sessionID.isEmpty && !contextURI.isEmpty {
                        self.lastShuffledKey = "\(sessionID)|\(contextURI)|\(self.shuffleGeneration)"
                    }
                    spLog("Fisher-Yates OK [\(reason)\(fromGetQueue ? "/GetQueue" : "/GetState")]: \(shuffledContext.count) pistes mélangées (file manuelle préservée: \(manualQueue.count), fin: \(trailingTracks.count), rev=\(queueRevision), ctx=\(contextURI))")
                } else {
                    spLog("SetQueue error=\(parsed.error) reasons='\(parsed.reasons)' (rev=\(queueRevision), fromGetQueue=\(fromGetQueue), retry=\(retryCount))")
                    if retryCount < 2 {
                        let fallbackNext = !fromGetQueue && !parsed.reasons.lowercased().contains("revision")
                        self.scheduleShuffle(delay: 0.35, reason: reason + "_retry", retryCount: retryCount + 1, useGetQueueFallback: fallbackNext)
                    }
                }
            }
        }

        let lt = spi.origCallSingle(
            contextPlayerService as NSString,
            method: "SetQueue" as NSString,
            payload: reqData as NSData,
            onResponse: respBlock as Any
        )
        storeLifetime(lt, id: setTokenID, clearsInFlightOnTimeout: true)
    }
}

// MARK: - Transport Swizzler (PAC-Safe method_exchangeImplementations)

private var installedTransports = Set<String>()
private let installLock = NSLock()

private func hookTransportClass(_ className: String) {
    installLock.lock()
    defer { installLock.unlock() }
    guard !installedTransports.contains(className) else { return }
    guard let cls: AnyClass = NSClassFromString(className) else {
        spTrace("Class not present: \(className)")
        return
    }

    let selSingle = Selector(("callSingle:method:payload:onResponse:"))
    let selStream = Selector(("callStream:method:payload:onResponse:"))
    let selOrigSingle = Selector(("eevee_sp_callSingle:method:payload:onResponse:"))
    let selOrigStream = Selector(("eevee_sp_callStream:method:payload:onResponse:"))

    guard let mSingle = class_getInstanceMethod(cls, selSingle),
          let mStream = class_getInstanceMethod(cls, selStream) else {
        spLog("Missing callSingle/callStream on \(className)")
        return
    }

    let singleBlock: @convention(block) (AnyObject, NSString?, NSString?, NSData?, AnyObject?) -> AnyObject? = {
        target, serviceNS, methodNS, payloadNS, onResponse in

        let spi = unsafeBitCast(target, to: ShufflePlusTransportSPI.self)
        var effectivePayload = payloadNS

        if shufflePlusEnabled(), let service = serviceNS as String?, let method = methodNS as String? {
            if service == contextPlayerService {
                ShufflePlusEngine.shared.registerTransport(target)

                if method == "SetShufflingContext", let data = payloadNS as Data? {
                    if let enabled = EsperantoProto.parseSetShufflingContext(data) {
                        if enabled {
                            ShufflePlusEngine.shared.onExplicitShuffleTrigger(reason: "SetShufflingContext", transport: target)
                        } else {
                            ShufflePlusEngine.shared.onExplicitShuffleOff()
                        }
                    }
                } else if method == "SetOptions", let data = payloadNS as Data? {
                    if let enabled = EsperantoProto.parseSetOptionsShuffling(data) {
                        if enabled {
                            ShufflePlusEngine.shared.onExplicitShuffleTrigger(reason: "SetOptions", transport: target)
                        } else {
                            ShufflePlusEngine.shared.onExplicitShuffleOff()
                        }
                    }
                } else if (method == "Play" || method == "PreparePlay"), let data = payloadNS as Data? {
                    let curShuf = ShufflePlusEngine.shared.isCurrentlyShufflingSync()
                    if let (patched, count) = EsperantoProto.maybeShufflePlayPayload(data, isPlayRequest: method == "Play", currentlyShuffling: curShuf) {
                        effectivePayload = patched as NSData
                        spLog("Pre-shuffled \(count) inline tracks on ContextPlayer.\(method)")
                    }
                }
            } else if service == playlistPlayService && method == "Play" {
                spTrace("Observed PlaylistPlayService.Play")
            }
        }

        return spi.origCallSingle(serviceNS, method: methodNS, payload: effectivePayload, onResponse: onResponse)
    }

    let streamBlock: @convention(block) (AnyObject, NSString?, NSString?, NSData?, AnyObject?) -> AnyObject? = {
        target, serviceNS, methodNS, payloadNS, onResponse in

        let spi = unsafeBitCast(target, to: ShufflePlusTransportSPI.self)
        var effectiveOnResponse: Any? = onResponse

        if let service = serviceNS as String?,
           let method = methodNS as String?,
           service == contextPlayerService {
            ShufflePlusEngine.shared.registerTransport(target)

            if method == "GetState", let origObj = onResponse {
                weak var weakTarget: AnyObject? = target
                let wrapped: @convention(block) (NSData?) -> ObjCBool = { data in
                    if let d = data as Data?, let t = weakTarget {
                        ShufflePlusEngine.shared.onContextPlayerState(d, transport: t)
                    }
                    let origFn = unsafeBitCast(origObj, to: (@convention(block) (NSData?) -> ObjCBool).self)
                    return origFn(data)
                }
                effectiveOnResponse = wrapped as Any
            }
        }

        return spi.origCallStream(serviceNS, method: methodNS, payload: payloadNS, onResponse: effectiveOnResponse)
    }

    let singleTypes = method_getTypeEncoding(mSingle)
    let streamTypes = method_getTypeEncoding(mStream)

    let addedSingle = class_addMethod(cls, selOrigSingle, imp_implementationWithBlock(singleBlock as Any), singleTypes)
    let addedStream = class_addMethod(cls, selOrigStream, imp_implementationWithBlock(streamBlock as Any), streamTypes)

    if addedSingle, let swSingle = class_getInstanceMethod(cls, selOrigSingle) {
        method_exchangeImplementations(mSingle, swSingle)
    }
    if addedStream, let swStream = class_getInstanceMethod(cls, selOrigStream) {
        method_exchangeImplementations(mStream, swStream)
    }

    installedTransports.insert(className)
    spLog("Hooked \(className) (callSingle=\(addedSingle), callStream=\(addedStream))")
}

// MARK: - Entry Point (called from EeveeSpotify.init() in Tweak.x.swift)

func activateEeveeShufflePlus() {
    guard shufflePlusEnabled() else {
        spLog("Désactivé (UserDefaults eeveeShufflePlusEnabled = false)")
        return
    }
    hookTransportClass("SPTEsperantoTransportBridgeImpl")
    hookTransportClass("SPTEsperantoCosmosTransport")
}
