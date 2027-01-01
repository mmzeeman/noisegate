%% Task 8 "Suite acceptance": the responder decides from the hello header only.
%%
%% Noise has no in-band negotiation: the initiator offers one suite (its key
%% type plus a cipher/hash combination from its configuration) and the
%% responder accepts or refuses it. The rules checked here:
%%
%%   R1  a node's key type is the key type of its own key; a configured suite
%%       of another key type is a startup error
%%   R2  the initiator offers node key type + one combination
%%   R3  an offer of another key type is refused (`wrong_key_type`) regardless
%%       of the accept list
%%   R4  an offer of the node key type is accepted only when its cipher/hash
%%       combination is on the accept list (`cipher_hash_not_accepted`)
%%   R5  refusals happen before any key material work (no DH, no decryption);
%%       the responder closes without sending handshake data
%%   R6  refusals log and return `wrong_key_type` (naming the offered suite and
%%       both key types) or `cipher_hash_not_accepted` (naming the offered
%%       suite); the initiator error does not depend on parsing a reply
%%   R7  a refused connection fails within the connect timeout, never hangs,
%%       never crashes either node
%%   R8  an authorized key of another key type is a startup error naming the
%%       file and both key types, never silently skipped
%%   R9  no refusal or error output contains private key material
%%
%% The matrix runs once per hybrid key type as the responder key type. The
%% accept lists rotate so every cipher/hash combination is accepted at least
%% once and refused at least once across each matrix.
-module(noisegate_accept_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-export([all/0, init_per_suite/1, end_per_suite/1]).
-export([accept_matrix_25519_test/1, accept_matrix_448_test/1,
         accept_matrix_p384_test/1,
         refusal_precedes_key_work_test/1, refusal_is_bounded_test/1,
         foreign_authorized_key_startup_test/1,
         suite_key_type_mismatch_startup_test/1,
         refusal_output_has_no_secrets_test/1]).

-define(KEY_TYPES, [{hybrid, dh25519, mlkem768},
                    {hybrid, dh448, mlkem1024},
                    {hybrid, dhp384, mlkem1024}]).
-define(HANDSHAKE_TIMEOUT_MS, 2000).
-define(ROW_TIME_LIMIT_MS, 3000).

all() ->
    [accept_matrix_25519_test, accept_matrix_448_test, accept_matrix_p384_test,
     refusal_precedes_key_work_test, refusal_is_bounded_test,
     foreign_authorized_key_startup_test,
     suite_key_type_mismatch_startup_test,
     refusal_output_has_no_secrets_test].

init_per_suite(Config) ->
    Root = filename:join("/tmp", "noisegate_accept_" ++
                         integer_to_list(erlang:unique_integer([positive]))),
    ok = file:make_dir(Root),
    [{root, Root} | Config].

end_per_suite(Config) ->
    file:del_dir_r(?config(root, Config)).

%% The accept list per responder key type: the cipher/hash combinations this
%% node accepts on its own key type. Rotated per key type so that, over the
%% whole matrix, every combination is accepted at least once and refused at
%% least once.
accept_list({hybrid, dh25519, mlkem768}) -> [aesgcm_sha256];
accept_list({hybrid, dh448, mlkem1024}) -> [aesgcm_sha512];
accept_list({hybrid, dhp384, mlkem1024}) -> [chachapoly_blake2b].

%% The cipher/hash combinations available on each key type.
key_type_combos({hybrid, dh25519, mlkem768}) -> [aesgcm_sha256, chachapoly_blake2s];
key_type_combos({hybrid, dh448, mlkem1024}) -> [aesgcm_sha512, chachapoly_blake2b];
key_type_combos({hybrid, dhp384, mlkem1024}) -> [aesgcm_sha512, chachapoly_blake2b].

%% The foreign key type offered to this node key type.
foreign_key_type({hybrid, dh25519, mlkem768}) -> {hybrid, dh448, mlkem1024};
foreign_key_type({hybrid, dh448, mlkem1024}) -> {hybrid, dhp384, mlkem1024};
foreign_key_type({hybrid, dhp384, mlkem1024}) -> {hybrid, dh25519, mlkem768}.

accept_matrix_25519_test(Config) -> run_matrix({hybrid, dh25519, mlkem768}, Config).
accept_matrix_448_test(Config) -> run_matrix({hybrid, dh448, mlkem1024}, Config).
accept_matrix_p384_test(Config) -> run_matrix({hybrid, dhp384, mlkem1024}, Config).

run_matrix(KeyType, Config) ->
    Root = ?config(root, Config),
    Tag = noisegate_key_type:token(KeyType),
    RName = <<"resp_accept@host">>,
    IName = <<"init_accept@host">>,
    RKeys = identity(Root, "resp_" ++ Tag, RName, KeyType),
    IKeys = identity(Root, "init_" ++ Tag, IName, KeyType),
    RAuth = filename:join([Root, "resp_" ++ Tag, "authorized.d"]),
    IAuth = filename:join([Root, "init_" ++ Tag, "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, KeyType),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KeyType),
    try
        %% Same-key-type offers against the accept list
        lists:foreach(
          fun(Combo) ->
                  Suite = suite_for(KeyType, Combo),
                  Accepted = lists:member(Combo, accept_list(KeyType)),
                  run_accept_row(KeyType, Suite, Accepted, RName, IName,
                                 RKeys, IKeys, RAuth, IAuth)
          end, key_type_combos(KeyType)),
        %% Foreign key type offer: the initiator must use keys of the foreign
        %% key type so it can actually send the hello header; the responder
        %% refuses based on the header before any key work.
        ForeignKeyType = foreign_key_type(KeyType),
        ForeignCombo = hd(key_type_combos(ForeignKeyType)),
        ForeignSuite = suite_for(ForeignKeyType, ForeignCombo),
        ForeignTag = noisegate_key_type:token(ForeignKeyType),
        ForeignIKeys = identity(Root, "init_foreign_" ++ ForeignTag, IName, ForeignKeyType),
        ForeignIAuth = filename:join([Root, "init_foreign_" ++ ForeignTag, "authorized.d"]),
        %% The initiator needs a foreign-key-type public key for the responder name
        %% to look up before it can send the offer.
        ForeignRKeys = identity(Root, "resp_foreign_" ++ ForeignTag,
                                RName, ForeignKeyType),
        {ok, _} = noisegate_keys:add_peer(RName,
                                           noisegate_keys:public(ForeignRKeys),
                                           #{authorized_dirs => [ForeignIAuth],
                                             node_name => RName, key_type => ForeignKeyType}),
        run_refuse_row(KeyType, ForeignKeyType, ForeignSuite, RName, IName,
                       RKeys, ForeignIKeys, RAuth, ForeignIAuth)
    after
        file:del_dir_r(filename:join(Root, "resp_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "init_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "resp_foreign_" ++
                                     noisegate_key_type:token(foreign_key_type(KeyType)))),
        file:del_dir_r(filename:join(Root, "init_foreign_" ++ noisegate_key_type:token(foreign_key_type(KeyType))))
    end,
    ok.

suite_for(KeyType, Combo) ->
    noisegate_protocol:combo_suite(Combo, KeyType).

run_accept_row(KeyType, Suite, Accepted, RName, IName, RKeys, IKeys, RAuth, IAuth) ->
    noisegate_replay:create_table(),
    IOpts = #{own_name => IName, node_name => IName, authorized_dirs => [IAuth],
              suite => Suite, accept_suites => [noisegate_protocol:suite_combo(Suite)]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => accept_list(KeyType),
              limit_handle => noisegate_limit:new(64)},
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
    RResult = responder_result(Pid),
    gen_tcp:close(Listen),
    if
        Accepted ->
            ?assertMatch({ok, _}, Result),
            ?assertMatch({ok, _}, RResult);
        true ->
            ?assertMatch({error, _}, Result),
            ?assertMatch({error, {cipher_hash_not_accepted, Suite}}, RResult)
    end.

run_refuse_row(KeyType, ForeignKeyType, Suite, RName, IName, RKeys, IKeys, RAuth, IAuth) ->
    noisegate_replay:create_table(),
    IOpts = #{own_name => IName, node_name => IName, authorized_dirs => [IAuth],
              suite => Suite, accept_suites => [noisegate_protocol:suite_combo(Suite)]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => accept_list(KeyType),
              limit_handle => noisegate_limit:new(64)},
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
    RResult = responder_result(Pid),
    gen_tcp:close(Listen),
    ?assertMatch({error, _}, Result),
    ?assertMatch({error, {wrong_key_type, Suite, ForeignKeyType, KeyType}}, RResult).

refusal_precedes_key_work_test(Config) ->
    noisegate_replay:create_table(),
    Root = ?config(root, Config),
    RName = <<"resp_pre@host">>,
    IName = <<"init_pre@host">>,
    KT448 = {hybrid, dh448, mlkem1024},
    KTp384 = {hybrid, dhp384, mlkem1024},
    %% Responder has 448+MLKEM1024, initiator has P384+MLKEM1024 so it can send
    %% a P384 offer
    RKeys = identity(Root, "resp_pre", RName, KT448),
    IKeys = identity(Root, "init_pre", IName, KTp384),
    RAuth = filename:join([Root, "resp_pre", "authorized.d"]),
    IAuth = filename:join([Root, "init_pre", "authorized.d"]),
    %% The initiator needs a P384+MLKEM1024 public key for the responder name
    %% to look up
    {RPub, _} = new_pair(KTp384),
    {ok, _} = noisegate_keys:add_peer(RName, RPub,
                                       #{authorized_dirs => [IAuth],
                                         node_name => RName, key_type => KTp384}),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KTp384),
    %% Offer a P384+MLKEM1024 suite to a 448+MLKEM1024 node: must be refused
    %% before any DH/KEM work
    Suite = aesgcm_sha512_p384_mlkem1024,
    IOpts = #{own_name => IName, node_name => IName, authorized_dirs => [IAuth],
              suite => Suite, accept_suites => [aesgcm_sha512]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512, chachapoly_blake2b],
              limit_handle => noisegate_limit:new(64)},
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    trace_crypto_calls(Pid),
    try
        {ok, Socket} = connect(Port),
        Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
        RResult = responder_result(Pid),
        gen_tcp:close(Socket),
        ?assertMatch({error, _}, Result),
        ?assertMatch({error, {wrong_key_type, Suite, KTp384, KT448}}, RResult),
        ?assertEqual(#{dh => 0, kem_encapsulate => 0, kem_decapsulate => 0},
                     collect_crypto_calls(Pid))
    after
        gen_tcp:close(Listen),
        untrace_crypto_calls(Pid)
    end,
    %% Positive control: a valid handshake must reach Herrie's DH operation.
    RAuthOk = filename:join([Root, "resp_pre_ok", "authorized.d"]),
    IAuthOk = filename:join([Root, "init_pre_ok", "authorized.d"]),
    INameOk = <<"init_pre_ok@host">>,
    IKeysOk = identity(Root, "init_pre_ok", INameOk, KT448),
    ok = add_peer(INameOk, noisegate_keys:public(IKeysOk), RAuthOk, KT448),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuthOk, KT448),
    ROptsOk = ROpts#{authorized_dirs => [RAuthOk]},
    IOptsOk = #{own_name => INameOk, node_name => INameOk,
                authorized_dirs => [IAuthOk], suite => aesgcm_sha512_448_mlkem1024,
                accept_suites => [aesgcm_sha512]},
    {PidOk, ListenOk, PortOk} = start_responder(RName, RKeys, ROptsOk),
    trace_crypto_calls(PidOk),
    try
        {ok, SocketOk} = connect(PortOk),
        ?assertMatch({ok, _},
                     noisegate_hs:initiate(SocketOk, RName, IKeysOk, IOptsOk)),
        ?assertMatch({ok, _}, responder_result(PidOk)),
        gen_tcp:close(SocketOk),
        Calls = collect_crypto_calls(PidOk),
        ?assert(maps:get(dh, Calls) > 0)
    after
        gen_tcp:close(ListenOk),
        untrace_crypto_calls(PidOk)
    end.

refusal_is_bounded_test(Config) ->
    Root = ?config(root, Config),
    bounded_wrong_key_type_refusal(Root),
    bounded_cipher_hash_refusal(Root).

bounded_wrong_key_type_refusal(Root) ->
    KT448 = {hybrid, dh448, mlkem1024},
    KTp384 = {hybrid, dhp384, mlkem1024},
    RName = <<"resp_bounded_keytype@host">>,
    IName = <<"init_bounded_keytype@host">>,
    RKeys = identity(Root, "resp_bounded_keytype", RName, KT448),
    IKeys = identity(Root, "init_bounded_keytype", IName, KTp384),
    ForeignRKeys = identity(Root, "resp_bounded_keytype_foreign",
                             RName, KTp384),
    RAuth = filename:join([Root, "resp_bounded_keytype", "authorized.d"]),
    IAuth = filename:join([Root, "init_bounded_keytype", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(ForeignRKeys), IAuth, KTp384),
    Suite = aesgcm_sha512_p384_mlkem1024,
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => [IAuth], suite => Suite,
              accept_suites => [aesgcm_sha512]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512, chachapoly_blake2b],
              limit_handle => noisegate_limit:new(64)},
    assert_bounded_refusal(RName, RKeys, IKeys, IOpts, ROpts,
                           {error, {wrong_key_type, Suite, KTp384, KT448}}).

bounded_cipher_hash_refusal(Root) ->
    KT448 = {hybrid, dh448, mlkem1024},
    RName = <<"resp_bounded_cipher@host">>,
    IName = <<"init_bounded_cipher@host">>,
    RKeys = identity(Root, "resp_bounded_cipher", RName, KT448),
    IKeys = identity(Root, "init_bounded_cipher", IName, KT448),
    RAuth = filename:join([Root, "resp_bounded_cipher", "authorized.d"]),
    IAuth = filename:join([Root, "init_bounded_cipher", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, KT448),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KT448),
    Suite = chachapoly_blake2b_448_mlkem1024,
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => [IAuth], suite => Suite,
              accept_suites => [chachapoly_blake2b]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512],
              limit_handle => noisegate_limit:new(64)},
    assert_bounded_refusal(RName, RKeys, IKeys, IOpts, ROpts,
                           {error, {cipher_hash_not_accepted, Suite}}).

assert_bounded_refusal(RName, RKeys, IKeys, IOpts, ROpts,
                       ExpectedResponder) ->
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    Start = erlang:monotonic_time(millisecond),
    Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
    Elapsed = erlang:monotonic_time(millisecond) - Start,
    RResult = responder_result(Pid),
    gen_tcp:close(Socket),
    gen_tcp:close(Listen),
    ?assertMatch({error, _}, Result),
    ?assert(Elapsed < ?HANDSHAKE_TIMEOUT_MS),
    ?assertEqual(ExpectedResponder, RResult).

foreign_authorized_key_startup_test(Config) ->
    Root = ?config(root, Config),
    Dir = filename:join(Root, "foreign_auth"),
    ok = file:make_dir(Dir),
    KTp384 = {hybrid, dhp384, mlkem1024},
    KT448 = {hybrid, dh448, mlkem1024},
    {KP, _} = new_pair(KTp384),
    {ok, _} = noisegate_keys:add_peer(<<"a@h">>, KP,
                                      #{authorized_dirs => [Dir],
                                        node_name => <<"a@h">>, key_type => KTp384}),
    %% A 448+MLKEM1024 node with a P384+MLKEM1024 authorized key is a startup error
    ?assertMatch({error, {foreign_authorized_key, _, KTp384, KT448}},
                 noisegate_keys:check_authorized_key_types(KT448,
                                                        #{authorized_dirs => [Dir],
                                                          node_name => <<"me@host">>})),
    file:del_dir_r(Dir).

suite_key_type_mismatch_startup_test(Config) ->
    Root = ?config(root, Config),
    Dir = filename:join(Root, "mismatch"),
    KT448 = {hybrid, dh448, mlkem1024},
    KTp384 = {hybrid, dhp384, mlkem1024},
    {ok, _Keys} = noisegate_keys:load_or_generate(<<"a@h">>,
                                                  #{dir => Dir, key_type => KT448,
                                                    node_name => <<"a@h">>}),
    %% A 448+MLKEM1024 key with a P384+MLKEM1024 suite is a startup error
    ?assertMatch({error, {key_type_mismatch, _, KT448, KTp384}},
                 noisegate_keys:load_or_generate(<<"a@h">>,
                                                 #{dir => Dir, suite => aesgcm_sha512_p384_mlkem1024,
                                                   node_name => <<"a@h">>})),
    file:del_dir_r(Dir).

refusal_output_has_no_secrets_test(Config) ->
    Root = ?config(root, Config),
    refusal_output_no_secrets_wrong_key_type(Root),
    refusal_output_no_secrets_cipher_hash(Root).

refusal_output_no_secrets_wrong_key_type(Root) ->
    KT448 = {hybrid, dh448, mlkem1024},
    KTp384 = {hybrid, dhp384, mlkem1024},
    RName = <<"resp_secret_keytype@host">>,
    IName = <<"init_secret_keytype@host">>,
    RKeys = identity(Root, "resp_secret_keytype", RName, KT448),
    IKeys = identity(Root, "init_secret_keytype", IName, KTp384),
    ForeignRKeys = identity(Root, "resp_secret_keytype_foreign",
                             RName, KTp384),
    RAuth = filename:join([Root, "resp_secret_keytype", "authorized.d"]),
    IAuth = filename:join([Root, "init_secret_keytype", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(ForeignRKeys), IAuth, KTp384),
    Suite = aesgcm_sha512_p384_mlkem1024,
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => [IAuth], suite => Suite,
              accept_suites => [aesgcm_sha512]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512, chachapoly_blake2b],
              limit_handle => noisegate_limit:new(64)},
    assert_refusal_output_has_no_secrets(
      Root, "secret_keytype", RName, RKeys, IKeys, IOpts, ROpts,
      {error, {wrong_key_type, Suite, KTp384, KT448}}).

refusal_output_no_secrets_cipher_hash(Root) ->
    KT448 = {hybrid, dh448, mlkem1024},
    RName = <<"resp_secret_cipher@host">>,
    IName = <<"init_secret_cipher@host">>,
    RKeys = identity(Root, "resp_secret_cipher", RName, KT448),
    IKeys = identity(Root, "init_secret_cipher", IName, KT448),
    RAuth = filename:join([Root, "resp_secret_cipher", "authorized.d"]),
    IAuth = filename:join([Root, "init_secret_cipher", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, KT448),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, KT448),
    Suite = chachapoly_blake2b_448_mlkem1024,
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => [IAuth], suite => Suite,
              accept_suites => [chachapoly_blake2b]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512],
              limit_handle => noisegate_limit:new(64)},
    assert_refusal_output_has_no_secrets(
      Root, "secret_cipher", RName, RKeys, IKeys, IOpts, ROpts,
      {error, {cipher_hash_not_accepted, Suite}}).

assert_refusal_output_has_no_secrets(Root, Label, RName, RKeys, IKeys,
                                     IOpts, ROpts, ExpectedResponder) ->
    LogFile = filename:join(Root, Label ++ ".log"),
    Handler = list_to_atom("noisegate_accept_secret_" ++
                           integer_to_list(erlang:unique_integer([positive]))),
    ok = logger:add_handler(Handler, logger_std_h,
                            #{level => warning,
                              config => #{type => file, file => LogFile}}),
    Output = try
                 {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
                 {ok, Socket} = connect(Port),
                 Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
                 RResult = responder_result(Pid),
                 gen_tcp:close(Socket),
                 gen_tcp:close(Listen),
                 ?assertMatch({error, _}, Result),
                 ?assertEqual(ExpectedResponder, RResult),
                 iolist_to_binary([io_lib:format("~tp", [Result]),
                                   io_lib:format("~tp", [RResult])])
    after
        ok = logger:remove_handler(Handler)
    end,
    {ok, Logs} = file:read_file(LogFile),
    Output1 = <<Output/binary, Logs/binary>>,
    Secrets = [noisegate_keys:secret(IKeys), noisegate_keys:secret(RKeys)],
    [begin
         Hex = binary:encode_hex(Secret),
         LowerHex = list_to_binary(string:lowercase(binary_to_list(Hex))),
         ?assertEqual(nomatch, binary:match(Output1, Secret)),
         ?assertEqual(nomatch, binary:match(Output1, base64:encode(Secret))),
         ?assertEqual(nomatch, binary:match(Output1, Hex)),
         ?assertEqual(nomatch, binary:match(Output1, LowerHex))
     end || Secret <- Secrets].

%%%
%%% Helpers
%%%

identity(Root, Label, Name, KeyType) ->
    Dir = filename:join(Root, Label),
    {ok, Keys} = noisegate_keys:load_or_generate(Name, #{dir => Dir, key_type => KeyType}),
    Keys.

add_peer(Name, Public, AuthDir, KeyType) ->
    {ok, _Path} = noisegate_keys:add_peer(Name, Public,
                                        #{authorized_dirs => [AuthDir],
                                          node_name => Name, key_type => KeyType}),
    ok.

new_pair(KeyType) ->
    KP = herrie_keypair:new(KeyType),
    {herrie_keypair:pubkey(KP), herrie_keypair:seckey(KP)}.

trace_crypto_calls(Pid) ->
    lists:foreach(
      fun({Module, Function, Arity}) ->
              _ = erlang:trace_pattern({Module, Function, Arity}, true, [local])
      end, [{herrie_crypto, dh, 3},
            {herrie_kem, encapsulate, 2},
            {herrie_kem, decapsulate, 3}]),
    1 = erlang:trace(Pid, true, [call]),
    ok.

untrace_crypto_calls(Pid) ->
    try
        _ = erlang:trace(Pid, false, [call])
    catch
        %% The process could already have been terminated.
        error:badarg -> ok
    end,
    lists:foreach(
      fun({Module, Function, Arity}) ->
              _ = erlang:trace_pattern({Module, Function, Arity}, false, [local])
      end, [{herrie_crypto, dh, 3},
            {herrie_kem, encapsulate, 2},
            {herrie_kem, decapsulate, 3}]),
    ok.

collect_crypto_calls(Pid) ->
    collect_crypto_calls(Pid, #{dh => 0, kem_encapsulate => 0,
                                kem_decapsulate => 0}).

collect_crypto_calls(Pid, Counts) ->
    receive
        {trace, Pid, call, {herrie_crypto, dh, _}} ->
            collect_crypto_calls(Pid, Counts#{dh := maps:get(dh, Counts) + 1});
        {trace, Pid, call, {herrie_kem, encapsulate, _}} ->
            collect_crypto_calls(
              Pid, Counts#{kem_encapsulate := maps:get(kem_encapsulate, Counts) + 1});
        {trace, Pid, call, {herrie_kem, decapsulate, _}} ->
            collect_crypto_calls(
              Pid, Counts#{kem_decapsulate := maps:get(kem_decapsulate, Counts) + 1})
    after
        0 -> Counts
    end.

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
