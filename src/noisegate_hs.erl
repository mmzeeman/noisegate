%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Noise XX handshake over a passive raw gen_tcp socket.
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


%% herrie API verified against the pinned source:
%%   herrie:handshake([{noise, ProtocolName}, {prologue, Prologue}, {s, StaticKeypair}], Role)
%%     creates the XX handshake state for the protocol name, prologue, static
%%     keypair and role.
%%   herrie:step_handshake(State, {send, Payload}) writes a message and
%%     herrie:step_handshake(State, {rcvd, Message}) reads one and returns its
%%     payload.
%%   herrie_hs_state:remote_keys(State) returns the remote static keypair;
%%     herrie_keypair:pubkey/1 extracts its public key.
%%   herrie_hs_state:finalize(State) returns the two split cipher states.
%%     It assigns initiator tx=CS1, rx=CS2 and responder rx=CS1, tx=CS2.
%%     The loopback transport test verifies this.

-module(noisegate_hs).

% On success the socket remains open immediately after the final handshake
% flight, ready for transport framing. An initiator returns without waiting for
% confirmation after sending message 3; if the responder rejects message 3,
% the initiator observes the closed socket on its next read.

-export([initiate/4, respond/4]).

-type suite() :: noisegate_protocol:suite().
-type result() :: #{send := herrie_cipher_state:state(),
                    recv := herrie_cipher_state:state(),
                    remote_name := binary(),
                    remote_key := binary(),
                    suite := suite(),
                    curve := noisegate_curves:curve()}.
-type opts() :: map().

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
                    SuiteId = noisegate_protocol:suite_id(Suite),
                    Header = noisegate_protocol:hello_header(SuiteId),
                    Prologue = noisegate_protocol:prologue(Header, TargetName),
                    Msg1Length = noisegate_protocol:msg1_length(Suite),
                    case handshake_state(Suite, Prologue, Keys, initiator) of
                        {ok, State0} ->
                            case herrie:step_handshake(State0, {send, <<>>}) of
                                {ok, send, Msg1, State1} when
                                        byte_size(Msg1) =:= Msg1Length ->
                                    Hello = noisegate_protocol:hello(SuiteId, Msg1),
                                    case binary:part(Hello, 0, 8) =:= Header of
                                        true ->
                                            case gen_tcp:send(Socket, Hello) of
                                                ok ->
                                                    initiate_reply(Socket, TargetName,
                                                                   maps:get(own_name, Opts),
                                                                   Suite, State1, Opts, Deadline);
                                                {error, Reason} ->
                                                    {error, Reason}
                                            end;
                                        false ->
                                            {error, handshake_failed}
                                    end;
                                {ok, _Direction, _Msg, _State} ->
                                    {error, handshake_failed};
                                {error, _} ->
                                    {error, handshake_failed}
                            end;
                        {error, _} ->
                            {error, bad_keys}
                    end
            end
    end.

initiate_reply(Socket, TargetName, OwnName, Suite, State1, Opts, Deadline) ->
    case read_exact(Socket, 8, Deadline) of
        {ok, ReplyHeader} ->
            case noisegate_protocol:parse_reply_header(ReplyHeader, Suite) of
                {ok, Msg2Len} ->
                    case read_exact(Socket, Msg2Len, Deadline) of
                        {ok, Msg2} ->
                            case herrie:step_handshake(State1, {rcvd, Msg2}) of
                                {ok, rcvd, Payload, State2} ->
                                    check_responder(Socket, TargetName, OwnName, Suite,
                                                    State2, Payload, Opts);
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

check_responder(Socket, TargetName, OwnName, Suite, State2, Payload, Opts0) ->
    Curve = noisegate_protocol:suite_curve(Suite),
    Opts = Opts0#{curve => Curve},
    case noisegate_protocol:decode_name(Payload) of
        {ok, TargetName} ->
            RemoteKey = remote_public_key(State2),
            case noisegate_keys:check_peer(TargetName, RemoteKey, Opts) of
                allowed ->
                    send_msg3(Socket, OwnName, Suite, TargetName, RemoteKey, State2);
                Reason ->
                    log_peer_rejection(TargetName, RemoteKey, Curve, Reason),
                    {error, {unauthorized_peer, Reason}}
            end;
        {ok, OtherName} ->
            RemoteKey = remote_public_key(State2),
            log_peer_rejection(OtherName, RemoteKey, Curve, name_mismatch),
            {error, target_name_mismatch};
        {error, Reason} ->
            {error, Reason}
    end.

send_msg3(Socket, OwnName, Suite, RemoteName, RemoteKey, State2) ->
    case herrie:step_handshake(State2,
                               {send, noisegate_protocol:encode_name(OwnName)}) of
        {ok, send, Msg3, State3} ->
            case gen_tcp:send(Socket, noisegate_protocol:msg3_frame(Msg3)) of
                ok ->
                    case herrie_hs_state:finalize(State3) of
                        {ok, Split} ->
                            {ok, result(Split, RemoteName, RemoteKey, Suite)}
                    end;
                {error, Reason} ->
                    {error, Reason}
            end;
        {error, _} ->
            {error, handshake_failed}
    end.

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
                {ok, Suite, _Msg1Len} ->
                    accept_offer(Socket, HelloHeader, OwnName, Suite, Keys,
                                 Opts, Combos, Deadline);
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

%% The suite offer in the hello header decides acceptance before any key
%% material work: an offer of another curve than the node's own key curve is
%% refused regardless of the accept list; an offer of the node curve is
%% accepted only when its cipher/hash combination is on the accept list.
accept_offer(Socket, HelloHeader, OwnName, Suite, Keys, Opts, Combos, Deadline) ->
    NodeCurve = noisegate_keys:curve(Keys),
    OfferedCurve = noisegate_protocol:suite_curve(Suite),
    case OfferedCurve =:= NodeCurve of
        false ->
            refuse_offer(Socket, Suite, Deadline,
                         {wrong_curve, Suite, OfferedCurve, NodeCurve});
        true ->
            Combo = noisegate_protocol:suite_combo(Suite),
            case lists:member(Combo, Combos) of
                true ->
                    respond_msg1(Socket, HelloHeader, OwnName, Suite, Keys,
                                 Opts, Deadline);
                false ->
                    refuse_offer(Socket, Suite, Deadline,
                                 {cipher_hash_not_accepted, Suite})
            end
    end.

%% A refused offer never reaches the handshake: the offered message 1 is read
%% and discarded (no DH, no decryption), then the connection is closed without
%% sending handshake data. The initiator observes the closed connection.
refuse_offer(Socket, Suite, Deadline, Refusal) ->
    log_refusal(Refusal),
    _ = read_exact(Socket, noisegate_protocol:msg1_length(Suite), Deadline),
    {error, Refusal}.

log_refusal({wrong_curve, Suite, OfferedCurve, NodeCurve}) ->
    logger:warning("noisegate_hs: refused suite ~ts: offered curve ~ts, "
                   "node curve ~ts (wrong_curve)",
                   [noisegate_protocol:noise_name(Suite),
                    noisegate_curves:token(OfferedCurve),
                    noisegate_curves:token(NodeCurve)]);
log_refusal({cipher_hash_not_accepted, Suite}) ->
    logger:warning("noisegate_hs: refused suite ~ts: cipher/hash combination "
                   "not accepted (cipher_hash_not_accepted)",
                   [noisegate_protocol:noise_name(Suite)]).

respond_msg1(Socket, HelloHeader, OwnName, Suite, Keys, Opts, Deadline) ->
    case read_exact(Socket, noisegate_protocol:msg1_length(Suite), Deadline) of
        {ok, Msg1} ->
            Prologue = noisegate_protocol:prologue(HelloHeader, OwnName),
            case handshake_state(Suite, Prologue, Keys, responder) of
                {ok, State0} ->
                    case herrie:step_handshake(State0, {rcvd, Msg1}) of
                        {ok, rcvd, <<>>, State1} ->
                            send_msg2(Socket, OwnName, Suite, State1, Opts, Deadline);
                        {ok, rcvd, _UnexpectedPayload, _State1} ->
                            {error, handshake_failed};
                        {error, _} ->
                            {error, handshake_failed}
                    end;
                {error, _} ->
                    {error, bad_keys}
            end;
        {error, _} = Error ->
            Error
    end.

send_msg2(Socket, OwnName, Suite, State1, Opts, Deadline) ->
    case herrie:step_handshake(State1,
                               {send, noisegate_protocol:encode_name(OwnName)}) of
        {ok, send, Msg2, State2} ->
            case gen_tcp:send(Socket, noisegate_protocol:reply_ok(Msg2)) of
                ok ->
                    receive_msg3(Socket, Suite, State2, Opts, Deadline);
                {error, Reason} ->
                    {error, Reason}
            end;
        {error, _} ->
            {error, handshake_failed}
    end.

receive_msg3(Socket, Suite, State2, Opts, Deadline) ->
    case read_exact(Socket, 2, Deadline) of
        {ok, Prefix} ->
            case noisegate_protocol:parse_msg3_prefix(Prefix, Suite) of
                {ok, Msg3Len} ->
                    case read_exact(Socket, Msg3Len, Deadline) of
                        {ok, Msg3} ->
                            process_msg3(Msg3, Suite, State2, Opts);
                        {error, _} = Error ->
                            Error
                    end;
                {error, _} = Error ->
                    Error
            end;
        {error, _} = Error ->
            Error
    end.

process_msg3(Msg3, Suite, State2, Opts0) ->
    Curve = noisegate_protocol:suite_curve(Suite),
    Opts = Opts0#{curve => Curve},
    case herrie:step_handshake(State2, {rcvd, Msg3}) of
        {ok, rcvd, Payload, State3} ->
            case noisegate_protocol:decode_name(Payload) of
                {ok, RemoteName} ->
                    RemoteKey = remote_public_key(State3),
                    case noisegate_keys:check_peer(RemoteName, RemoteKey, Opts) of
                        allowed ->
                            case herrie_hs_state:finalize(State3) of
                                {ok, Split} ->
                                    {ok, result(Split, RemoteName, RemoteKey, Suite)}
                            end;
                        Reason ->
                            log_peer_rejection(RemoteName, RemoteKey, Curve, Reason),
                            {error, {unauthorized_peer, Reason}}
                    end;
                {error, Reason} ->
                    {error, Reason}
            end;
        {error, _} ->
            {error, handshake_failed}
    end.

handshake_state(Suite, Prologue, Keys, Role) ->
    Curve = noisegate_protocol:suite_curve(Suite),
    DhLen = noisegate_curves:dhlen(Curve),
    DhPkLen = noisegate_curves:dhpklen(Curve),
    try {noisegate_keys:curve(Keys), noisegate_keys:public(Keys), noisegate_keys:secret(Keys)} of
        {KeyCurve, Public, Secret} when KeyCurve =:= Curve,
                                        byte_size(Public) =:= DhPkLen,
                                        byte_size(Secret) =:= DhLen ->
            KeyPair = herrie_keypair:new(Curve, Secret, Public),
            herrie:handshake([{noise, noisegate_protocol:noise_name(Suite)},
                              {prologue, Prologue},
                              {s, KeyPair}],
                             Role);
        {KeyCurve, _, _} ->
            {error, {curve_mismatch, KeyCurve, Curve}}
    catch
        _:_ -> {error, bad_keys}
    end.

remote_public_key(State) ->
    herrie_keypair:pubkey(herrie_hs_state:remote_keys(State)).

result(#{tx := Send, rx := Recv}, RemoteName, RemoteKey, Suite) ->
    #{send => Send,
      recv => Recv,
      remote_name => RemoteName,
      remote_key => RemoteKey,
      suite => Suite,
      curve => noisegate_protocol:suite_curve(Suite)}.

%% The accept list holds cipher/hash combinations (no curves): an offer of
%% the node curve is accepted when its combination is listed here.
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
