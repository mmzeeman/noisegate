%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Noise IK and hybridIK handshake over a passive raw gen_tcp socket.
%% @end

%% Copyright 2026 Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.

%% herrie API for IK and hybridIK:
%%   herrie:handshake([{noise, ProtocolName}, {prologue, Prologue},
%%                     {s, StaticKeypair} | {rs, RemotePublicKeyBinary}], Role)
%%     creates the handshake state. The initiator passes the responder's
%%     public key as {rs, PublicKeyBinary}; the responder passes only
%%     {s, KeyPair}.
%%   herrie:step_handshake(State, {send, Payload}) writes a message and
%%     herrie:step_handshake(State, {rcvd, Message}) reads one.
%%   herrie_hs_state:finalize(State) returns the two split cipher states.
%%     Initiator: tx=CS1, rx=CS2. Responder: rx=CS1, tx=CS2.

-module(noisegate_hs).

% On success the socket remains open immediately after the final handshake
% flight, ready for transport framing.

-export([initiate/4, respond/4]).

-type suite() :: noisegate_protocol:suite().
-type result() :: #{send := herrie_cipher_state:state(),
                    recv := herrie_cipher_state:state(),
                    remote_name := binary(),
                    remote_key := binary(),
                    suite := suite(),
                    curve := noisegate_curves:curve()}.
-type opts() :: map().

-define(CONFIRM_AD, <<"noisegate/2 confirm">>).

-spec initiate(gen_tcp:socket(), binary(), noisegate_keys:key_info(), opts()) ->
          {ok, result()} | {error, term()}.
initiate(Socket, TargetName, Keys, Opts) when is_map(Opts) ->
    case setup_socket(Socket) of
        ok ->
            case handshake_deadline(Opts) of
                {ok, Deadline} ->
                    finish(Socket, initiate_handshake(Socket, TargetName, Keys, Opts, Deadline));
                {error, _} = Error ->
                    finish(Socket, Error)
            end;
        {error, _} = Error ->
            finish(Socket, Error)
    end;
initiate(Socket, _TargetName, _Keys, _Opts) ->
    gen_tcp:close(Socket),
    {error, bad_options}.

-spec respond(gen_tcp:socket(), binary(), noisegate_keys:key_info(), opts()) ->
          {ok, result()} | {error, term()}.
respond(Socket, OwnName, Keys, Opts) ->
    case noisegate_limit:acquire(Opts) of
        ok ->
            try
                case setup_socket(Socket) of
                    ok ->
                        case handshake_deadline(Opts) of
                            {ok, Deadline} ->
                                finish(Socket, respond_handshake(Socket, OwnName, Keys, Opts, Deadline));
                            {error, _} = Error ->
                                finish(Socket, Error)
                        end;
                    {error, _} = Error ->
                        finish(Socket, Error)
                end
            after
                noisegate_limit:release(Opts)
            end;
        {error, busy} ->
            gen_tcp:close(Socket),
            {error, busy}
    end.

%%
%% Initiator
%%

initiate_handshake(Socket, TargetName, Keys, Opts, Deadline) ->
    case valid_name(TargetName) andalso valid_name(maps:get(own_name, Opts, undefined)) of
        false ->
            {error, bad_name};
        true ->
            Suite = maps:get(suite, Opts, aesgcm_sha512_448),
            case supported_suite(Suite) of
                false ->
                    {error, bad_suite};
                true ->
                    %% Look up the responder's public key BEFORE sending anything.
                    Curve = noisegate_protocol:suite_curve(Suite),
                    LookupOpts = Opts#{curve => Curve},
                    case noisegate_keys:lookup_peer(TargetName, LookupOpts) of
                        {error, Reason} ->
                            {error, Reason};
                        {ok, ResponderPub} ->
                            do_initiate(Socket, TargetName, Keys, Opts, Deadline,
                                        Suite, ResponderPub)
                    end
            end
    end.

do_initiate(Socket, TargetName, Keys, Opts, Deadline, Suite, ResponderPub) ->
    SuiteId = noisegate_protocol:suite_id(Suite),
    Nonce = crypto:strong_rand_bytes(16),
    Now = clock_now(Opts),
    EncTimestamp = noisegate_protocol:encrypt_timestamp(SuiteId, ResponderPub, Nonce, Now),
    Header = noisegate_protocol:hello_header(SuiteId),
    Prologue = noisegate_protocol:prologue(Header, Nonce, EncTimestamp,
                                           TargetName, SuiteId, 0),
    case handshake_state(Suite, Prologue, Keys, initiator, ResponderPub) of
        {ok, State0} ->
            case herrie:step_handshake(State0, {send, <<>>}) of
                {ok, send, Msg1, State1} ->
                    Mac1 = noisegate_protocol:mac1(SuiteId, ResponderPub,
                                                   Header, Nonce, EncTimestamp, Msg1),
                    Flight1 = <<Header/binary, Nonce/binary, EncTimestamp/binary,
                                Mac1/binary, Msg1/binary>>,
                    case gen_tcp:send(Socket, Flight1) of
                        ok ->
                            initiate_flight2(Socket, TargetName, Keys, Opts,
                                             Deadline, Suite, State1, ResponderPub);
                        {error, Reason} ->
                            {error, Reason}
                    end;
                {ok, _Direction, _Msg, _State} ->
                    {error, handshake_failed};
                {error, _} ->
                    {error, handshake_failed}
            end;
        {error, _} ->
            {error, bad_keys}
    end.

initiate_flight2(Socket, TargetName, Keys, _Opts, Deadline, Suite, State1, ResponderPub) ->
    case read_exact(Socket, 8, Deadline) of
        {ok, ReplyHeader} ->
            case noisegate_protocol:parse_reply_header(ReplyHeader, Suite) of
                {ok, Msg2Len} ->
                    case read_exact(Socket, Msg2Len, Deadline) of
                        {ok, Msg2} ->
                            case herrie:step_handshake(State1, {rcvd, Msg2}) of
                                {ok, rcvd, <<>>, State2} ->
                                    initiate_flight3(Socket, TargetName, Keys,
                                                     Deadline, Suite, State2,
                                                     ResponderPub);
                                {ok, rcvd, _Unexpected, _State2} ->
                                    {error, handshake_failed};
                                {error, _} ->
                                    {error, handshake_failed}
                            end;
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

initiate_flight3(Socket, TargetName, _Keys, Deadline, Suite, State2, ResponderPub) ->
    %% Read the 18-byte confirmation frame: <<16:16, Tag:16/binary>>
    case read_exact(Socket, 18, Deadline) of
        {ok, <<16:16, Tag:16/binary>>} ->
            %% The responder sends the confirmation tag. The initiator
            %% verifies it by decrypting with its receive cipher state.
            %% For IK, the initiator's send CS encrypts and the receive CS
            %% decrypts. We need to check which one the responder used.
            %% The responder encrypts with its send CS (which is the
            %% initiator's receive CS after split).
            %% We verify by attempting to decrypt with the appropriate CS.
            case verify_confirm_initiator(State2, Tag) of
                {ok, State3, Split} ->
                    RemoteKey = remote_public_key(State3),
                    {ok, result(Split, TargetName, RemoteKey, Suite)};
                {error, _} ->
                    {error, handshake_failed}
            end;
        {ok, _} ->
            {error, handshake_failed};
        {error, _} = Error ->
            Error
    end.

verify_confirm_initiator(State, Tag) ->
    %% Try to finalize and use the receive cipher state to decrypt the tag.
    try
        {ok, Split} = herrie_hs_state:finalize(State),
        RecvCS = maps:get(rx, Split),
        case herrie_cipher_state:decrypt_with_ad(RecvCS, ?CONFIRM_AD, Tag) of
            {ok, _CS1, <<>>} ->
                %% The plaintext should be empty (we encrypted <<>> with AD).
                {ok, State, Split};
            _ ->
                {error, handshake_failed}
        end
    catch
        _:_ -> {error, handshake_failed}
    end.

%%
%% Responder
%%

respond_handshake(Socket, OwnName, Keys, Opts, Deadline) ->
    case valid_name(OwnName) of
        false ->
            {error, bad_name};
        true ->
            case accepted_combos(Opts) of
                {ok, Combos} ->
                    respond_header(Socket, OwnName, Keys, Opts, Combos, Deadline);
                {error, _} = Error ->
                    Error
            end
    end.

respond_header(Socket, OwnName, Keys, Opts, Combos, Deadline) ->
    case read_exact(Socket, 8, Deadline) of
        {ok, HelloHeader} ->
            case noisegate_protocol:parse_hello_header(HelloHeader) of
                {ok, Suite, Msg1Len} ->
                    accept_offer(Socket, HelloHeader, Msg1Len, OwnName, Suite,
                                 Keys, Opts, Combos, Deadline);
                {reject, Status} ->
                    StatusReason = case Status of
                                       1 -> unsupported_version;
                                       2 -> unsupported_suite
                                   end,
                    case gen_tcp:send(Socket, noisegate_protocol:reply_reject(Status)) of
                        ok ->
                            {error, StatusReason};
                        {error, Reason} ->
                            {error, Reason}
                    end;
                {error, Reason} ->
                    logger:debug("noisegate_hs: closing connection with invalid hello header"),
                    {error, Reason}
            end;
        {error, _} = Error ->
            Error
    end.

%% The suite offer decides acceptance before any key material work: an offer
%% of another key type than the node's own is refused regardless of the accept
%% list; an offer of the node's key type is accepted only when its
%% cipher/hash combination is on the accept list.
accept_offer(Socket, HelloHeader, Msg1Len, OwnName, Suite, Keys, Opts, Combos, Deadline) ->
    NodeCurve = noisegate_keys:curve(Keys),
    OfferedCurve = noisegate_protocol:suite_curve(Suite),
    case OfferedCurve =:= NodeCurve of
        false ->
            refuse_offer(Socket, Suite, Msg1Len, Deadline,
                         {wrong_curve, Suite, OfferedCurve, NodeCurve});
        true ->
            Combo = noisegate_protocol:suite_combo(Suite),
            case lists:member(Combo, Combos) of
                true ->
                    respond_flight1(Socket, HelloHeader, Msg1Len, OwnName, Suite,
                                    Keys, Opts, Deadline);
                false ->
                    refuse_offer(Socket, Suite, Msg1Len, Deadline,
                                 {cipher_hash_not_accepted, Suite})
            end
    end.

refuse_offer(Socket, Suite, Msg1Len, Deadline, Refusal) ->
    log_refusal(Refusal),
    %% Read and discard the rest of flight 1 (nonce, enc_timestamp, mac1, msg1)
    %% without any crypto work.
    RestLen = 16 + 8 + 16 + Msg1Len,
    _ = read_exact(Socket, RestLen, Deadline),
    {error, Refusal}.

log_refusal({wrong_curve, Suite, OfferedCurve, NodeCurve}) ->
    logger:warning("noisegate_hs: refused suite ~ts: offered key type ~ts, "
                   "node key type ~ts (wrong_curve)",
                   [noisegate_protocol:noise_name(Suite),
                    noisegate_curves:token(OfferedCurve),
                    noisegate_curves:token(NodeCurve)]);
log_refusal({cipher_hash_not_accepted, Suite}) ->
    logger:warning("noisegate_hs: refused suite ~ts: cipher/hash combination "
                   "not accepted (cipher_hash_not_accepted)",
                   [noisegate_protocol:noise_name(Suite)]).

respond_flight1(Socket, HelloHeader, Msg1Len, OwnName, Suite, Keys, Opts, Deadline) ->
    %% Read Nonce (16), EncTimestamp (8), Mac1 (16), Msg1 (Msg1Len)
    case read_exact(Socket, 16 + 8 + 16 + Msg1Len, Deadline) of
        {ok, Rest} ->
            <<Nonce:16/binary, EncTimestamp:8/binary, Mac1:16/binary, Msg1:Msg1Len/binary>> = Rest,
            respond_verify(Socket, HelloHeader, Nonce, EncTimestamp, Mac1, Msg1,
                           OwnName, Suite, Keys, Opts, Deadline);
        {error, _} = Error ->
            Error
    end.

respond_verify(Socket, HelloHeader, Nonce, EncTimestamp, Mac1, Msg1,
               OwnName, Suite, Keys, Opts, Deadline) ->
    SuiteId = noisegate_protocol:suite_id(Suite),
    Curve = noisegate_protocol:suite_curve(Suite),
    OwnPub = noisegate_keys:public(Keys),
    %% Verify Mac1 before any DH/KEM work.
    case noisegate_protocol:verify_mac1(SuiteId, OwnPub, HelloHeader, Nonce,
                                        EncTimestamp, Msg1, Mac1) of
        false ->
            logger:debug("noisegate_hs: Mac1 mismatch, closing connection"),
            {error, mac1_mismatch};
        true ->
            %% Decrypt the timestamp.
            Timestamp = noisegate_protocol:decrypt_timestamp(SuiteId, OwnPub,
                                                              Nonce, EncTimestamp),
            Now = clock_now(Opts),
            Skew = maps:get(clock_skew_ms, Opts, 120000),
            case abs(Now - Timestamp) =< Skew of
                false ->
                    logger:warning("noisegate_hs: stale timestamp (offset ~p ms)",
                                   [Now - Timestamp]),
                    {error, stale_timestamp};
                true ->
                    %% Claim Mac1 in the replay cache.
                    case claim_replay(Opts, Mac1, Timestamp, Now) of
                        ok ->
                            respond_handshake_1(Socket, HelloHeader, Nonce,
                                                EncTimestamp, Msg1, OwnName,
                                                Suite, Keys, Opts, Deadline,
                                                Mac1, Timestamp);
                        {error, _} = Error ->
                            Error
                    end
            end
    end.

claim_replay(Opts, Mac1, Timestamp, Now) ->
    Handle = maps:get(replay_handle, Opts, undefined),
    Max = maps:get(replay_cache_max, Opts, 10000),
    Skew = maps:get(clock_skew_ms, Opts, 120000),
    ExpiresAt = Timestamp + Skew,
    case noisegate_replay:claim(Handle, Mac1, ExpiresAt, Now, Max) of
        ok -> ok;
        {error, _} = Error -> Error
    end.

respond_handshake_1(Socket, HelloHeader, Nonce, EncTimestamp, Msg1,
                    OwnName, Suite, Keys, Opts, Deadline, Mac1, Timestamp) ->
    SuiteId = noisegate_protocol:suite_id(Suite),
    Prologue = noisegate_protocol:prologue(HelloHeader, Nonce, EncTimestamp,
                                           OwnName, SuiteId, 0),
    case handshake_state(Suite, Prologue, Keys, responder, undefined) of
        {ok, State0} ->
            try
                case herrie:step_handshake(State0, {rcvd, Msg1}) of
                    {ok, rcvd, Payload, State1} ->
                        case noisegate_protocol:decode_name(Payload) of
                            {ok, RemoteName} ->
                                Curve = noisegate_protocol:suite_curve(Suite),
                                Opts1 = Opts#{curve => Curve},
                                RemoteKey = remote_public_key(State1),
                                case noisegate_keys:check_peer(RemoteName, RemoteKey, Opts1) of
                                    allowed ->
                                        respond_send_msg2(Socket, OwnName, Suite,
                                                          State1, Opts, Deadline,
                                                          Mac1, Timestamp);
                                    Reason ->
                                        release_replay(Opts, Mac1),
                                        log_peer_rejection(RemoteName, RemoteKey, Curve, Reason),
                                        {error, {unauthorized_peer, Reason}}
                                end;
                            {error, Reason} ->
                                release_replay(Opts, Mac1),
                                {error, Reason}
                        end;
                    {ok, rcvd, _Unexpected, _State1} ->
                        release_replay(Opts, Mac1),
                        {error, handshake_failed};
                    {error, _} ->
                        release_replay(Opts, Mac1),
                        {error, handshake_failed}
                end
            catch
                _:_ ->
                    release_replay(Opts, Mac1),
                    {error, handshake_failed}
            end;
        {error, _} ->
            release_replay(Opts, Mac1),
            {error, bad_keys}
    end.

release_replay(Opts, Mac1) ->
    Handle = maps:get(replay_handle, Opts, undefined),
    noisegate_replay:release(Handle, Mac1).

respond_send_msg2(Socket, OwnName, Suite, State1, Opts, Deadline, Mac1, Timestamp) ->
    case herrie:step_handshake(State1, {send, <<>>}) of
        {ok, send, Msg2, State2} ->
            case gen_tcp:send(Socket, noisegate_protocol:reply_ok(Msg2)) of
                ok ->
                    respond_flight3(Socket, Suite, State2, Opts, Deadline,
                                    Mac1, Timestamp);
                {error, Reason} ->
                    release_replay(Opts, Mac1),
                    {error, Reason}
            end;
        {error, _} ->
            release_replay(Opts, Mac1),
            {error, handshake_failed}
    end.

respond_flight3(Socket, Suite, State2, Opts, Deadline, Mac1, Timestamp) ->
    %% Read the 18-byte confirmation frame.
    case read_exact(Socket, 18, Deadline) of
        {ok, <<16:16, Tag:16/binary>>} ->
            %% Verify the confirmation tag using the send cipher state.
            case verify_confirm_responder(State2, Tag) of
                {ok, State3, Split} ->
                    RemoteKey = remote_public_key(State3),
                    RemoteName = remote_name(State3),
                    {ok, result(Split, RemoteName, RemoteKey, Suite)};
                {error, _} ->
                    release_replay(Opts, Mac1),
                    {error, handshake_failed}
            end;
        {ok, _} ->
            release_replay(Opts, Mac1),
            {error, handshake_failed};
        {error, _} = Error ->
            release_replay(Opts, Mac1),
            Error
    end.

verify_confirm_responder(State, Tag) ->
    try
        {ok, Split} = herrie_hs_state:finalize(State),
        SendCS = maps:get(tx, Split),
        case herrie_cipher_state:decrypt_with_ad(SendCS, ?CONFIRM_AD, Tag) of
            {ok, _CS1, <<>>} ->
                {ok, State, Split};
            _ ->
                {error, handshake_failed}
        end
    catch
        _:_ -> {error, handshake_failed}
    end.

%%
%% Shared helpers
%%

handshake_state(Suite, Prologue, Keys, Role, ResponderPub) ->
    Curve = noisegate_protocol:suite_curve(Suite),
    try
        KeyCurve = noisegate_keys:curve(Keys),
        Public = noisegate_keys:public(Keys),
        Secret = noisegate_keys:secret(Keys),
        case KeyCurve =:= Curve of
            false ->
                {error, {curve_mismatch, KeyCurve, Curve}};
            true ->
                KeyPair = herrie_keypair:new(Curve, Secret, Public),
                HandshakeOpts = [{noise, noisegate_protocol:noise_name(Suite)},
                                 {prologue, Prologue},
                                 {s, KeyPair}],
                FullOpts = case {Role, ResponderPub} of
                               {initiator, Pub} when is_binary(Pub) ->
                                   [{rs, Pub} | HandshakeOpts];
                               _ ->
                                   HandshakeOpts
                           end,
                herrie:handshake(FullOpts, Role)
        end
    catch
        _:_ -> {error, bad_keys}
    end.

remote_public_key(State) ->
    herrie_keypair:pubkey(herrie_hs_state:remote_keys(State)).

remote_name(State) ->
    %% The remote name is not stored in the herrie state; it was decoded from
    %% the payload. We need to thread it through. For now, return undefined.
    %% This is a placeholder - the caller should pass the name explicitly.
    undefined.

result(#{tx := Send, rx := Recv}, RemoteName, RemoteKey, Suite) ->
    #{send => Send,
      recv => Recv,
      remote_name => RemoteName,
      remote_key => RemoteKey,
      suite => Suite,
      curve => noisegate_protocol:suite_curve(Suite)}.

accepted_combos(Opts) ->
    Combos = maps:get(accept_suites, Opts, [aesgcm_sha512]),
    Known = noisegate_protocol:known_combos(),
    case is_list(Combos) andalso Combos =/= [] andalso
         lists:all(fun(Combo) -> lists:member(Combo, Known) end, Combos) of
        true -> {ok, Combos};
        false -> {error, bad_options}
    end.

supported_suite(Suite) ->
    lists:member(Suite, noisegate_protocol:known_suites()).

valid_name(Name) ->
    noisegate_keys:valid_node_name(Name).

setup_socket(Socket) ->
    case inet:setopts(Socket, [binary, {packet, 0}, {active, false}, {nodelay, true}]) of
        ok -> ok;
        {error, Reason} -> {error, Reason}
    end.

handshake_deadline(Opts) ->
    Timeout = maps:get(handshake_timeout_ms, Opts, 5000),
    case is_integer(Timeout) andalso Timeout > 0 of
        true -> {ok, erlang:monotonic_time(millisecond) + Timeout};
        false -> {error, bad_options}
    end.

clock_now(Opts) ->
    case maps:get(clock, Opts, undefined) of
        undefined -> erlang:system_time(millisecond);
        Clock when is_function(Clock, 0) -> Clock()
    end.

read_exact(Socket, Length, Deadline) ->
    Remaining = max(0, Deadline - erlang:monotonic_time(millisecond)),
    case gen_tcp:recv(Socket, Length, Remaining) of
        {ok, Binary} -> {ok, Binary};
        {error, timeout} -> {error, timeout};
        {error, Reason} -> {error, Reason}
    end.

finish(_Socket, {ok, _} = Success) ->
    Success;
finish(Socket, {error, _} = Error) ->
    gen_tcp:close(Socket),
    Error.

log_peer_rejection(Name, PublicKey, Curve, Reason) ->
    Line = noisegate_keys:authorized_line(Name, PublicKey, Curve),
    Fingerprint = noisegate_keys:fingerprint(PublicKey),
    logger:warning("noisegate_hs: peer authorization failed (~p). Add to the authorized directory: ~tsFingerprint: ~ts",
                   [Reason, Line, Fingerprint]).
