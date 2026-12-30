%% Loopback integration tests for the hybridIK (DH + ML-KEM-1024) suites.
%%
%% Tests the four hybrid suites (IDs 11-14):
%%   11: Noise_hybridIK_448+MLKEM1024_AESGCM_SHA512
%%   12: Noise_hybridIK_448+MLKEM1024_ChaChaPoly_BLAKE2b
%%   13: Noise_hybridIK_P384+MLKEM1024_AESGCM_SHA512
%%   14: Noise_hybridIK_P384+MLKEM1024_ChaChaPoly_BLAKE2b
%%
%% Hybrid suites need OTP 28.1+ with OpenSSL 3.5+ for ML-KEM. When ML-KEM is
%% missing the tests skip with a message, unless NOISEGATE_REQUIRE_MLKEM=1
%% is set, in which case a missing KEM is a failure.
-module(noisegate_hybridIK_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-define(HYBRID_SUITES,
        [{11, aesgcm_sha512_448_mlkem1024, {hybrid, dh448, mlkem1024}},
         {12, chachapoly_blake2b_448_mlkem1024, {hybrid, dh448, mlkem1024}},
         {13, aesgcm_sha512_p384_mlkem1024, {hybrid, dhp384, mlkem1024}},
         {14, chachapoly_blake2b_p384_mlkem1024, {hybrid, dhp384, mlkem1024}}]).

%% Expected Noise protocol names (literal table, per the work description).
-define(NOISE_NAMES,
        [{aesgcm_sha512_448_mlkem1024,
          <<"Noise_hybridIK_448+MLKEM1024_AESGCM_SHA512">>},
         {chachapoly_blake2b_448_mlkem1024,
          <<"Noise_hybridIK_448+MLKEM1024_ChaChaPoly_BLAKE2b">>},
         {aesgcm_sha512_p384_mlkem1024,
          <<"Noise_hybridIK_P384+MLKEM1024_AESGCM_SHA512">>},
         {chachapoly_blake2b_p384_mlkem1024,
          <<"Noise_hybridIK_P384+MLKEM1024_ChaChaPoly_BLAKE2b">>}]).

-export([all/0, init_per_suite/1, end_per_suite/1]).
-export([noise_names/1,
         handshake_suite_11/1, handshake_suite_12/1,
         handshake_suite_13/1, handshake_suite_14/1,
         msg_lengths_suite_11/1, msg_lengths_suite_12/1,
         msg_lengths_suite_13/1, msg_lengths_suite_14/1,
         wrong_responder_key/1]).

all() ->
    [noise_names,
     handshake_suite_11, handshake_suite_12,
     handshake_suite_13, handshake_suite_14,
     msg_lengths_suite_11, msg_lengths_suite_12,
     msg_lengths_suite_13, msg_lengths_suite_14,
     wrong_responder_key].

init_per_suite(Config) ->
    case mlkem_supported() of
        true ->
            Root = filename:join("/tmp", "noisegate_hybridik_" ++
                                 integer_to_list(erlang:unique_integer([positive]))),
            ok = file:make_dir(Root),
            [{root, Root} | Config];
        false ->
            case os:getenv("NOISEGATE_REQUIRE_MLKEM") of
                "1" ->
                    ct:fail("ML-KEM is required (NOISEGATE_REQUIRE_MLKEM=1) but not supported");
                _ ->
                    {skip, "ML-KEM not supported (need OTP 28.1+ with OpenSSL 3.5+)"}
            end
    end.

end_per_suite(Config) ->
    case ?config(root, Config) of
        undefined -> ok;
        Root -> file:del_dir_r(Root)
    end.

%%%
%%% Noise name verification
%%%

noise_names(_Config) ->
    lists:foreach(
      fun({Suite, ExpectedName}) ->
              ?assertEqual(ExpectedName, noisegate_protocol:noise_name(Suite))
      end, ?NOISE_NAMES),
    ok.

%%%
%%% Loopback handshake tests
%%%

handshake_suite_11(Config) -> handshake_suite(11, Config).
handshake_suite_12(Config) -> handshake_suite(12, Config).
handshake_suite_13(Config) -> handshake_suite(13, Config).
handshake_suite_14(Config) -> handshake_suite(14, Config).

handshake_suite(SuiteId, Config) ->
    case mlkem_supported() of
        true -> handshake_suite_1(SuiteId, Config);
        false -> {skip, "ML-KEM-1024 not supported"}
    end.

handshake_suite_1(SuiteId, Config) ->
    {SuiteId, Suite, KeyType} = lists:keyfind(SuiteId, 1, ?HYBRID_SUITES),
    noisegate_replay:create_table(),
    Root = ?config(root, Config),
    Tag = noisegate_key_type:token(KeyType) ++ "_" ++ atom_to_list(Suite),
    IName = <<"init_hybrid@host">>,
    RName = <<"resp_hybrid@host">>,
    IKeys = hybrid_identity(Root, "initiator_" ++ Tag, IName, KeyType),
    RKeys = hybrid_identity(Root, "responder_" ++ Tag, RName, KeyType),
    IAuth = filename:join([Root, "initiator_" ++ Tag, "authorized.d"]),
    RAuth = filename:join([Root, "responder_" ++ Tag, "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, KeyType),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KeyType),
    try
        IOpts = initiator_opts(IName, IAuth, Suite),
        ROpts = responder_opts(RName, RAuth, Suite),
        {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
        {ok, Socket} = connect(Port),
        {ok, IResult} = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
        {ok, RResult} = responder_result(Pid),
        %% Both sides report the right name
        ?assertEqual(RName, maps:get(remote_name, IResult)),
        ?assertEqual(IName, maps:get(remote_name, RResult)),
        %% Both sides report the right key
        ?assertEqual(noisegate_keys:public(RKeys), maps:get(remote_key, IResult)),
        ?assertEqual(noisegate_keys:public(IKeys), maps:get(remote_key, RResult)),
        %% Both sides report the right suite
        ?assertEqual(Suite, maps:get(suite, IResult)),
        ?assertEqual(Suite, maps:get(suite, RResult)),
        %% Both sides report the right key type
        ?assertEqual(KeyType, maps:get(curve, IResult)),
        ?assertEqual(KeyType, maps:get(curve, RResult)),
        %% One packet in each direction decrypts
        Payload = crypto:strong_rand_bytes(4096),
        ?assertEqual([Payload],
                     transport_packets(maps:get(send, IResult),
                                       maps:get(recv, RResult), Payload)),
        ?assertEqual([Payload],
                     transport_packets(maps:get(send, RResult),
                                       maps:get(recv, IResult), Payload)),
        gen_tcp:close(Socket),
        gen_tcp:close(Listen)
    after
        file:del_dir_r(filename:join(Root, "initiator_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "responder_" ++ Tag))
    end,
    ok.

%%%
%%% Message length formula tests
%%%

msg_lengths_suite_11(Config) -> msg_lengths(11, Config).
msg_lengths_suite_12(Config) -> msg_lengths(12, Config).
msg_lengths_suite_13(Config) -> msg_lengths(13, Config).
msg_lengths_suite_14(Config) -> msg_lengths(14, Config).

msg_lengths(SuiteId, Config) ->
    case mlkem_supported() of
        true -> msg_lengths_1(SuiteId, Config);
        false -> {skip, "ML-KEM-1024 not supported"}
    end.

msg_lengths_1(SuiteId, _Config) ->
    {SuiteId, Suite, KeyType} = lists:keyfind(SuiteId, 1, ?HYBRID_SUITES),
    %% For hybridIK with ML-KEM-1024:
    %%   K = 1568 (KEM public key length)
    %%   C = 1568 (KEM ciphertext length)
    %%   D = DH public key length (57 for 448, 97 for P384)
    D = noisegate_key_type:dhpklen(KeyType),
    K = 1568,
    C = 1568,
    %% Msg1 formula: C + (D + K) + (D + 16) + (K + 16) + (2 + N + 16)
    %% With N = 3 (minimum name length):
    N = 3,
    ExpectedMsg1Min = C + (D + K) + (D + 16) + (K + 16) + (2 + N + 16),
    %% With N = 255 (maximum name length):
    NMax = 255,
    ExpectedMsg1Max = C + (D + K) + (D + 16) + (K + 16) + (2 + NMax + 16),
    {Min, Max} = noisegate_protocol:msg1_length_range(Suite),
    ?assertEqual(ExpectedMsg1Min, Min),
    ?assertEqual(ExpectedMsg1Max, Max),
    %% Msg2 formula: C + (C + 16) + (D + K) + 16
    ExpectedMsg2 = C + (C + 16) + (D + K) + 16,
    ?assertEqual(ExpectedMsg2, noisegate_protocol:msg2_length(Suite)),
    ok.

%%%
%%% Wrong responder key on the initiator side
%%%

wrong_responder_key(Config) ->
    case mlkem_supported() of
        true -> wrong_responder_key_1(Config);
        false -> {skip, "ML-KEM-1024 not supported"}
    end.

wrong_responder_key_1(Config) ->
    noisegate_replay:create_table(),
    Root = ?config(root, Config),
    KeyType = {hybrid, dh448, mlkem1024},
    Suite = aesgcm_sha512_448_mlkem1024,
    Tag = "wrongkey",
    IName = <<"init_wrong@host">>,
    RName = <<"resp_wrong@host">>,
    IKeys = hybrid_identity(Root, "initiator_" ++ Tag, IName, KeyType),
    RKeys = hybrid_identity(Root, "responder_" ++ Tag, RName, KeyType),
    %% Generate a DIFFERENT responder key to use as the "wrong" key
    WrongRKeys = hybrid_identity(Root, "responder_wrong_" ++ Tag,
                                 <<"wrong@host">>, KeyType),
    IAuth = filename:join([Root, "initiator_" ++ Tag, "authorized.d"]),
    RAuth = filename:join([Root, "responder_" ++ Tag, "authorized.d"]),
    %% Authorize the WRONG key for the responder name
    ok = add_peer(RName, noisegate_keys:public(WrongRKeys), IAuth, KeyType),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KeyType),
    try
        IOpts = initiator_opts(IName, IAuth, Suite),
        ROpts = responder_opts(RName, RAuth, Suite),
        {_Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
        {ok, Socket} = connect(Port),
        %% The initiator looks up the wrong key, so the handshake fails
        Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
        ?assertMatch({error, _}, Result),
        gen_tcp:close(Listen)
    after
        file:del_dir_r(filename:join(Root, "initiator_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "responder_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "responder_wrong_" ++ Tag))
    end,
    ok.

%%%
%%% Helpers
%%%

mlkem_supported() ->
    try crypto:supports(kems) of
        Kems -> lists:member(mlkem1024, Kems)
    catch
        error:function_clause -> false
    end.

hybrid_identity(Root, Label, Name, KeyType) ->
    Dir = filename:join(Root, Label),
    {ok, Keys} = noisegate_keys:load_or_generate(Name, #{dir => Dir, curve => KeyType}),
    Keys.

add_peer(Name, Public, AuthDir, KeyType) ->
    {ok, _Path} = noisegate_keys:add_peer(Name, Public,
                                        #{authorized_dirs => [AuthDir],
                                          node_name => Name, curve => KeyType}),
    ok.

initiator_opts(Name, AuthDir, Suite) ->
    #{own_name => Name, node_name => Name, authorized_dirs => [AuthDir],
      suite => Suite, accept_suites => [noisegate_protocol:suite_combo(Suite)]}.

responder_opts(Name, AuthDir, Suite) ->
    #{node_name => Name, authorized_dirs => [AuthDir],
      accept_suites => [noisegate_protocol:suite_combo(Suite)],
      limit_handle => noisegate_limit:new(64),
      replay_handle => noisegate_replay}.

start_responder(Name, Keys, Opts) ->
    {ok, Listen} = gen_tcp:listen(0, [binary, {packet, 0}, {active, false},
                                     {reuseaddr, true}, {ip, {127, 0, 0, 1}}]),
    {ok, {_Address, Port}} = inet:sockname(Listen),
    Parent = self(),
    Pid = spawn(fun() ->
                        {ok, Socket} = gen_tcp:accept(Listen),
                        Result = noisegate_hs:respond(Socket, Name, Keys, Opts),
                        Parent ! {responder_result, self(), Result}
                end),
    {Pid, Listen, Port}.

connect(Port) ->
    gen_tcp:connect({127, 0, 0, 1}, Port,
                    [binary, {packet, 0}, {active, false}], 2000).

responder_result(Pid) ->
    receive
        {responder_result, Pid, Result} -> Result
    after 5000 ->
        ct:fail({responder_timeout, Pid})
    end.

transport_packets(SendCS, RecvCS, Payload) ->
    Sender = noisegate_protocol:new_sender(SendCS, #{}),
    Receiver = noisegate_protocol:new_receiver(RecvCS, #{}),
    Frames = packet_frames(Sender, noisegate_protocol:tx_packet(Payload), []),
    {Events, _Receiver} =
        lists:foldl(fun(Frame, {Acc, R}) ->
                            {ok, FrameEvents, R1} =
                                noisegate_protocol:rx_feed(R, iolist_to_binary(Frame)),
                            {Acc ++ FrameEvents, R1}
                    end,
                    {[], Receiver}, Frames),
    [iolist_to_binary(Packet) || {packet, Packet} <- Events].

packet_frames(Sender, Pending, Acc) ->
    case noisegate_protocol:tx_next(Sender, Pending) of
        {Frame, _Sender1, done} ->
            lists:reverse([Frame | Acc]);
        {Frame, Sender1, more, Pending1} ->
            packet_frames(Sender1, Pending1, [Frame | Acc])
    end.
