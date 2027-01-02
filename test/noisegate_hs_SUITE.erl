%% Loopback integration tests for the raw-socket Noise hybridIK handshake.
-module(noisegate_hs_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-export([all/0, init_per_suite/1, end_per_suite/1]).
-export([success_hybrid_25519/1, success_hybrid_448/1,
         initiator_rejects_untrusted_responder/1,
         responder_rejects_unknown_initiator/1,
         responder_rejects_denied_initiator/1,
         wrong_responder_key/1,
         suite_mismatch/1,
         logs_do_not_contain_secret_key/1]).

all() ->
    [success_hybrid_25519, success_hybrid_448,
     initiator_rejects_untrusted_responder,
     responder_rejects_unknown_initiator, responder_rejects_denied_initiator,
     wrong_responder_key,
     suite_mismatch,
     logs_do_not_contain_secret_key].

init_per_suite(Config) ->
    Root = filename:join("/tmp", "noisegate_hs_" ++
                         integer_to_list(erlang:unique_integer([positive]))),
    ok = file:make_dir(Root),
    IName = <<"init@host">>,
    RName = <<"resp@host">>,
    KT = {hybrid, dh25519, mlkem768},
    {IKeys, IAuth} = identity(Root, "initiator", IName, KT),
    {RKeys, RAuth} = identity(Root, "responder", RName, KT),
    [{root, Root}, {i_name, IName}, {r_name, RName},
     {i_keys, IKeys}, {r_keys, RKeys}, {i_auth, IAuth}, {r_auth, RAuth}
     | Config].

end_per_suite(Config) ->
    file:del_dir_r(?config(root, Config)).

%%%
%%% Success tests
%%%

success_hybrid_25519(Config) ->
    success({hybrid, dh25519, mlkem768}, aesgcm_sha256_25519_mlkem768, Config).

success_hybrid_448(Config) ->
    success({hybrid, dh448, mlkem1024}, aesgcm_sha512_448_mlkem1024, Config).

success(KeyType, Suite, Config) ->
    reset_authorizations(Config),
    Root = ?config(root, Config),
    Tag = noisegate_key_type:token(KeyType) ++ "_" ++ atom_to_list(Suite),
    IName = <<"init_success@host">>,
    RName = <<"resp_success@host">>,
    IKeys = identity_keys(Root, "init_" ++ Tag, IName, KeyType),
    RKeys = identity_keys(Root, "resp_" ++ Tag, RName, KeyType),
    IAuth = filename:join([Root, "init_" ++ Tag, "authorized.d"]),
    RAuth = filename:join([Root, "resp_" ++ Tag, "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, KeyType),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KeyType),
    try
        noisegate_replay:create_table(),
        IOpts = initiator_opts(IName, IAuth, Suite),
        ROpts = responder_opts(RName, RAuth, Suite),
        {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
        {ok, Socket} = connect(Port),
        {ok, IResult} = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
        {ok, RResult} = responder_result(Pid),
        ?assertEqual(RName, maps:get(remote_name, IResult)),
        ?assertEqual(noisegate_keys:public(RKeys), maps:get(remote_key, IResult)),
        ?assertEqual(IName, maps:get(remote_name, RResult)),
        ?assertEqual(noisegate_keys:public(IKeys), maps:get(remote_key, RResult)),
        ?assertEqual(Suite, maps:get(suite, IResult)),
        ?assertEqual(Suite, maps:get(suite, RResult)),
        ?assertEqual(KeyType, maps:get(key_type, IResult)),
        ?assertEqual(KeyType, maps:get(key_type, RResult)),
        %% Transport: one packet each direction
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
        file:del_dir_r(filename:join(Root, "init_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "resp_" ++ Tag))
    end,
    ok.

%%%
%%% Rejection tests
%%%

initiator_rejects_untrusted_responder(Config) ->
    reset_authorizations(Config),
    noisegate_replay:create_table(),
    RName = ?config(r_name, Config),
    IName = ?config(i_name, Config),
    RKeys = ?config(r_keys, Config),
    IKeys = ?config(i_keys, Config),
    Suite = aesgcm_sha256_25519_mlkem768,
    IOpts = initiator_opts(IName, ?config(i_auth, Config), Suite),
    ROpts = responder_opts(RName, ?config(r_auth, Config), Suite),
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    ?assertEqual({error, unknown_peer}, noisegate_hs:initiate(Socket, RName, IKeys, IOpts)),
    ?assertEqual({error, closed}, responder_result(Pid)),
    gen_tcp:close(Listen),
    ok.

responder_rejects_unknown_initiator(Config) ->
    reset_authorizations(Config),
    noisegate_replay:create_table(),
    RName = ?config(r_name, Config),
    IName = ?config(i_name, Config),
    RKeys = ?config(r_keys, Config),
    IKeys = ?config(i_keys, Config),
    KT = {hybrid, dh25519, mlkem768},
    Suite = aesgcm_sha256_25519_mlkem768,
    ok = add_peer(RName, noisegate_keys:public(RKeys), ?config(i_auth, Config), KT),
    IOpts = initiator_opts(IName, ?config(i_auth, Config), Suite),
    ROpts = responder_opts(RName, ?config(r_auth, Config), Suite),
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    ?assertMatch({error, _}, noisegate_hs:initiate(Socket, RName, IKeys, IOpts)),
    ?assertMatch({error, {unauthorized_peer, unknown_name}}, responder_result(Pid)),
    gen_tcp:close(Listen),
    ok.

responder_rejects_denied_initiator(Config) ->
    reset_authorizations(Config),
    noisegate_replay:create_table(),
    RName = ?config(r_name, Config),
    IName = ?config(i_name, Config),
    RKeys = ?config(r_keys, Config),
    IKeys = ?config(i_keys, Config),
    KT = {hybrid, dh25519, mlkem768},
    Suite = aesgcm_sha256_25519_mlkem768,
    %% Add a different key for the initiator name
    {OtherKP} = {herrie_keypair:new(KT)},
    OtherPub = herrie_keypair:pubkey(OtherKP),
    {ok, _} = noisegate_keys:add_peer(IName, OtherPub,
                                      #{authorized_dirs => [?config(r_auth, Config)],
                                        node_name => IName, key_type => KT}),
    ok = add_peer(RName, noisegate_keys:public(RKeys), ?config(i_auth, Config), KT),
    IOpts = initiator_opts(IName, ?config(i_auth, Config), Suite),
    ROpts = responder_opts(RName, ?config(r_auth, Config), Suite),
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    ?assertMatch({error, _}, noisegate_hs:initiate(Socket, RName, IKeys, IOpts)),
    ?assertMatch({error, {unauthorized_peer, denied}}, responder_result(Pid)),
    gen_tcp:close(Listen),
    ok.

wrong_responder_key(Config) ->
    reset_authorizations(Config),
    noisegate_replay:create_table(),
    Root = ?config(root, Config),
    RName = <<"resp_wrong@host">>,
    IName = <<"init_wrong@host">>,
    KT = {hybrid, dh25519, mlkem768},
    Suite = aesgcm_sha256_25519_mlkem768,
    RKeys = identity_keys(Root, "resp_wrong", RName, KT),
    IKeys = identity_keys(Root, "init_wrong", IName, KT),
    %% Generate a DIFFERENT responder key
    WrongRKeys = identity_keys(Root, "resp_wrong2", <<"wrong@host">>, KT),
    IAuth = filename:join([Root, "init_wrong", "authorized.d"]),
    RAuth = filename:join([Root, "resp_wrong", "authorized.d"]),
    %% Authorize the WRONG key for the responder name
    ok = add_peer(RName, noisegate_keys:public(WrongRKeys), IAuth, KT),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KT),
    try
        IOpts = initiator_opts(IName, IAuth, Suite),
        ROpts = responder_opts(RName, RAuth, Suite),
        {_Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
        {ok, Socket} = connect(Port),
        ?assertMatch({error, _}, noisegate_hs:initiate(Socket, RName, IKeys, IOpts)),
        gen_tcp:close(Listen)
    after
        file:del_dir_r(filename:join(Root, "resp_wrong")),
        file:del_dir_r(filename:join(Root, "init_wrong")),
        file:del_dir_r(filename:join(Root, "resp_wrong2"))
    end,
    ok.

suite_mismatch(Config) ->
    reset_authorizations(Config),
    noisegate_replay:create_table(),
    RName = ?config(r_name, Config),
    RKeys = ?config(r_keys, Config),
    IName = ?config(i_name, Config),
    IKeys = ?config(i_keys, Config),
    KT = {hybrid, dh25519, mlkem768},
    ok = add_peer(RName, noisegate_keys:public(RKeys), ?config(i_auth, Config), KT),
    IOpts = initiator_opts(IName, ?config(i_auth, Config), chachapoly_blake2s_25519_mlkem768),
    ROpts = responder_opts(RName, ?config(r_auth, Config), aesgcm_sha256_25519_mlkem768),
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    ?assertEqual({error, closed}, noisegate_hs:initiate(Socket, RName, IKeys, IOpts)),
    ?assertEqual({error, {cipher_hash_not_accepted, chachapoly_blake2s_25519_mlkem768}},
                 responder_result(Pid)),
    gen_tcp:close(Listen),
    ok.

logs_do_not_contain_secret_key(Config) ->
    reset_authorizations(Config),
    noisegate_replay:create_table(),
    RName = ?config(r_name, Config),
    IName = ?config(i_name, Config),
    RKeys = ?config(r_keys, Config),
    IKeys = ?config(i_keys, Config),
    KT = {hybrid, dh25519, mlkem768},
    Suite = aesgcm_sha256_25519_mlkem768,
    ok = add_peer(RName, noisegate_keys:public(RKeys), ?config(i_auth, Config), KT),
    ok = add_peer(IName, noisegate_keys:public(IKeys), ?config(r_auth, Config), KT),
    IOpts = initiator_opts(IName, ?config(i_auth, Config), Suite),
    ROpts = responder_opts(RName, ?config(r_auth, Config), Suite),
    LogFile = filename:join(?config(root, Config), "captured.log"),
    Handler = noisegate_hs_secret_check,
    ok = logger:add_handler(Handler, logger_std_h,
                            #{level => warning,
                              config => #{type => file, file => LogFile}}),
    try
        {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
        {ok, Socket} = connect(Port),
        ?assertMatch({ok, _}, noisegate_hs:initiate(Socket, RName, IKeys, IOpts)),
        ?assertMatch({ok, _}, responder_result(Pid)),
        gen_tcp:close(Socket),
        gen_tcp:close(Listen)
    after
        ok = logger:remove_handler(Handler)
    end,
    {ok, Logs} = file:read_file(LogFile),
    Secrets = [noisegate_keys:secret(IKeys), noisegate_keys:secret(RKeys)],
    [begin
         ?assertEqual(nomatch, binary:match(Logs, base64:encode(Secret))),
         ?assertEqual(nomatch, binary:match(Logs, Secret))
     end || Secret <- Secrets],
    ok.

%%%
%%% Helpers
%%%

identity(Root, Label, Name, KeyType) ->
    Dir = filename:join(Root, Label),
    Auth = filename:join(Dir, "authorized.d"),
    {ok, Keys} = noisegate_keys:load_or_generate(Name, #{dir => Dir, key_type => KeyType}),
    {Keys, Auth}.

identity_keys(Root, Label, Name, KeyType) ->
    Dir = filename:join(Root, Label),
    {ok, Keys} = noisegate_keys:load_or_generate(Name, #{dir => Dir, key_type => KeyType}),
    Keys.

reset_authorizations(Config) ->
    [case file:del_dir_r(Dir) of
         ok -> ok;
         {error, enoent} -> ok
     end || Dir <- [?config(i_auth, Config), ?config(r_auth, Config)]],
    ok.

add_peer(Name, Public, AuthDir, KeyType) ->
    {ok, _Path} = noisegate_keys:add_peer(Name, Public,
                                        #{authorized_dirs => [AuthDir],
                                          node_name => Name, key_type => KeyType}),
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
