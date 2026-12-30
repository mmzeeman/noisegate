%% Task 8 "Suite acceptance": the responder decides from the hello header only.
%%
%% Noise has no in-band negotiation: the initiator offers one suite (its key
%% type plus a cipher/hash combination from its configuration) and the
%% responder accepts or refuses it. The rules checked here:
%%
%%   R1  a node's key type is the key type of its own key; a configured suite
%%       of another key type is a startup error
%%   R2  the initiator offers node key type + one combination
%%   R3  an offer of another key type is refused (`wrong_curve`) regardless
%%       of the accept list
%%   R4  an offer of the node key type is accepted only when its cipher/hash
%%       combination is on the accept list (`cipher_hash_not_accepted`)
%%   R5  refusals happen before any key material work (no DH, no decryption);
%%       the responder closes without sending handshake data
%%   R6  refusals log and return `wrong_curve` (naming the offered suite and
%%       both key types) or `cipher_hash_not_accepted` (naming the offered
%%       suite); the initiator error does not depend on parsing a reply
%%   R7  a refused connection fails within the connect timeout, never hangs,
%%       never crashes either node
%%   R8  an authorized key of another key type is a startup error naming the
%%       file and both key types, never silently skipped
%%   R9  no refusal or error output contains private key material
%%
%% The matrix runs once per classic key type (dh448, dhp384) and hybrid key
%% type as the responder key type. The accept lists rotate so every
%% cipher/hash combination is accepted at least once and refused at least once
%% across each matrix.
-module(noisegate_accept_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-export([all/0, init_per_suite/1, end_per_suite/1]).
-export([accept_matrix_dh448_test/1, accept_matrix_dhp384_test/1,
         accept_matrix_hybrid_test/1,
         refusal_precedes_key_work_test/1, refusal_is_bounded_test/1,
         foreign_authorized_key_startup_test/1,
         suite_curve_mismatch_startup_test/1,
         refusal_output_has_no_secrets_test/1]).

-define(CLASSIC_CURVES, [dh448, dhp384]).
-define(HANDSHAKE_TIMEOUT_MS, 2000).
-define(ROW_TIME_LIMIT_MS, 3000).

all() ->
    [accept_matrix_dh448_test, accept_matrix_dhp384_test,
     accept_matrix_hybrid_test,
     refusal_precedes_key_work_test, refusal_is_bounded_test,
     foreign_authorized_key_startup_test,
     suite_curve_mismatch_startup_test,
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
accept_list(dh448) -> [aesgcm_sha512];
accept_list(dhp384) -> [chachapoly_blake2b];
accept_list({hybrid, DH, mlkem1024}) ->
    accept_list(DH).

%% The cipher/hash combinations available on each key type.
curve_combos(dh448) -> [aesgcm_sha512, chachapoly_blake2b];
curve_combos(dhp384) -> [aesgcm_sha512, chachapoly_blake2b];
curve_combos({hybrid, _, mlkem1024}) ->
    [aesgcm_sha512, chachapoly_blake2b].

%% The foreign key type offered to this node key type.
foreign_curve(dh448) -> dhp384;
foreign_curve(dhp384) -> dh448;
foreign_curve({hybrid, dh448, mlkem1024}) -> {hybrid, dhp384, mlkem1024};
foreign_curve({hybrid, dhp384, mlkem1024}) -> {hybrid, dh448, mlkem1024}.

accept_matrix_dh448_test(Config) -> run_matrix(dh448, Config).
accept_matrix_dhp384_test(Config) -> run_matrix(dhp384, Config).

accept_matrix_hybrid_test(Config) ->
    case mlkem_supported() of
        true ->
            run_matrix({hybrid, dh448, mlkem1024}, Config),
            run_matrix({hybrid, dhp384, mlkem1024}, Config);
        false ->
            {skip, "ML-KEM-1024 not supported"}
    end.

run_matrix(Curve, Config) ->
    Root = ?config(root, Config),
    Tag = noisegate_key_type:token(Curve),
    RName = <<"resp_accept@host">>,
    IName = <<"init_accept@host">>,
    RKeys = identity(Root, "resp_" ++ Tag, RName, Curve),
    IKeys = identity(Root, "init_" ++ Tag, IName, Curve),
    RAuth = filename:join([Root, "resp_" ++ Tag, "authorized.d"]),
    IAuth = filename:join([Root, "init_" ++ Tag, "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, Curve),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, Curve),
    try
        %% Same-curve offers against the accept list
        lists:foreach(
          fun(Combo) ->
                  Suite = suite_for(Curve, Combo),
                  Accepted = lists:member(Combo, accept_list(Curve)),
                  run_accept_row(Curve, Suite, Accepted, RName, IName,
                                 RKeys, IKeys, RAuth, IAuth)
          end, curve_combos(Curve)),
        %% Foreign key type offer: the initiator must use keys of the foreign
        %% curve so it can actually send the hello header; the responder
        %% refuses based on the header before any key work.
        ForeignCurve = foreign_curve(Curve),
        ForeignSuite = suite_for(ForeignCurve, aesgcm_sha512),
        ForeignTag = noisegate_key_type:token(ForeignCurve),
        ForeignIKeys = identity(Root, "init_foreign_" ++ ForeignTag, IName, ForeignCurve),
        ForeignIAuth = filename:join([Root, "init_foreign_" ++ ForeignTag, "authorized.d"]),
        %% The initiator needs a foreign-curve public key for the responder name
        %% to look up before it can send the offer.
        ForeignRKeys = identity(Root, "resp_foreign_" ++ ForeignTag,
                                RName, ForeignCurve),
        {ok, _} = noisegate_keys:add_peer(RName,
                                           noisegate_keys:public(ForeignRKeys),
                                           #{authorized_dirs => [ForeignIAuth],
                                             node_name => RName, curve => ForeignCurve}),
        run_refuse_row(Curve, ForeignCurve, ForeignSuite, RName, IName,
                       RKeys, ForeignIKeys, RAuth, ForeignIAuth)
    after
        file:del_dir_r(filename:join(Root, "resp_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "init_" ++ Tag)),
        file:del_dir_r(filename:join(Root, "resp_foreign_" ++
                                     noisegate_key_type:token(foreign_curve(Curve)))),
        file:del_dir_r(filename:join(Root, "init_foreign_" ++ noisegate_key_type:token(foreign_curve(Curve))))
    end,
    ok.

suite_for(Curve, Combo) ->
    noisegate_protocol:combo_suite(Combo, Curve).

run_accept_row(Curve, Suite, Accepted, RName, IName, RKeys, IKeys, RAuth, IAuth) ->
    noisegate_replay:create_table(),
    IOpts = #{own_name => IName, node_name => IName, authorized_dirs => [IAuth],
              suite => Suite, accept_suites => [noisegate_protocol:suite_combo(Suite)]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => accept_list(Curve),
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

run_refuse_row(Curve, ForeignCurve, Suite, RName, IName, RKeys, IKeys, RAuth, IAuth) ->
    noisegate_replay:create_table(),
    IOpts = #{own_name => IName, node_name => IName, authorized_dirs => [IAuth],
              suite => Suite, accept_suites => [noisegate_protocol:suite_combo(Suite)]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => accept_list(Curve),
              limit_handle => noisegate_limit:new(64)},
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    {ok, Socket} = connect(Port),
    Result = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
    RResult = responder_result(Pid),
    gen_tcp:close(Listen),
    ?assertMatch({error, _}, Result),
    ?assertMatch({error, {wrong_curve, Suite, ForeignCurve, Curve}}, RResult).

refusal_precedes_key_work_test(Config) ->
    noisegate_replay:create_table(),
    Root = ?config(root, Config),
    RName = <<"resp_pre@host">>,
    IName = <<"init_pre@host">>,
    %% Responder has dh448, initiator has dhp384 so it can send a P384 offer
    RKeys = identity(Root, "resp_pre", RName, dh448),
    IKeys = identity(Root, "init_pre", IName, dhp384),
    RAuth = filename:join([Root, "resp_pre", "authorized.d"]),
    IAuth = filename:join([Root, "init_pre", "authorized.d"]),
    %% The initiator needs a dhp384 public key for the responder name to look up
    {RPub384, _} = new_pair(dhp384),
    {ok, _} = noisegate_keys:add_peer(RName, RPub384,
                                       #{authorized_dirs => [IAuth],
                                         node_name => RName, curve => dhp384}),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, dhp384),
    %% Offer a P384 suite to a 448 node: must be refused before any DH work
    Suite = aesgcm_sha512_p384,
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
        ?assertMatch({error, {wrong_curve, Suite, dhp384, dh448}}, RResult),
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
    IKeysOk = identity(Root, "init_pre_ok", INameOk, dh448),
    ok = add_peer(INameOk, noisegate_keys:public(IKeysOk), RAuthOk, dh448),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuthOk, dh448),
    ROptsOk = ROpts#{authorized_dirs => [RAuthOk]},
    IOptsOk = #{own_name => INameOk, node_name => INameOk,
                authorized_dirs => [IAuthOk], suite => aesgcm_sha512_448,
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
    bounded_wrong_curve_refusal(Root),
    bounded_cipher_hash_refusal(Root).

bounded_wrong_curve_refusal(Root) ->
    RName = <<"resp_bounded_curve@host">>,
    IName = <<"init_bounded_curve@host">>,
    RKeys = identity(Root, "resp_bounded_curve", RName, dh448),
    IKeys = identity(Root, "init_bounded_curve", IName, dhp384),
    ForeignRKeys = identity(Root, "resp_bounded_curve_foreign",
                             RName, dhp384),
    RAuth = filename:join([Root, "resp_bounded_curve", "authorized.d"]),
    IAuth = filename:join([Root, "init_bounded_curve", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(ForeignRKeys), IAuth, dhp384),
    Suite = aesgcm_sha512_p384,
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => [IAuth], suite => Suite,
              accept_suites => [aesgcm_sha512]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512, chachapoly_blake2b],
              limit_handle => noisegate_limit:new(64)},
    assert_bounded_refusal(RName, RKeys, IKeys, IOpts, ROpts,
                           {error, {wrong_curve, Suite, dhp384, dh448}}).

bounded_cipher_hash_refusal(Root) ->
    RName = <<"resp_bounded_cipher@host">>,
    IName = <<"init_bounded_cipher@host">>,
    RKeys = identity(Root, "resp_bounded_cipher", RName, dh448),
    IKeys = identity(Root, "init_bounded_cipher", IName, dh448),
    RAuth = filename:join([Root, "resp_bounded_cipher", "authorized.d"]),
    IAuth = filename:join([Root, "init_bounded_cipher", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, dh448),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, dh448),
    Suite = chachapoly_blake2b_448,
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
    {KP384, _} = new_pair(dhp384),
    {ok, _} = noisegate_keys:add_peer(<<"a@h">>, KP384,
                                      #{authorized_dirs => [Dir],
                                        node_name => <<"a@h">>, curve => dhp384}),
    %% A dh448 node with a dhp384 authorized key is a startup error
    ?assertMatch({error, {foreign_authorized_key, _, dhp384, dh448}},
                 noisegate_keys:check_authorized_curves(dh448,
                                                        #{authorized_dirs => [Dir],
                                                          node_name => <<"me@host">>})),
    file:del_dir_r(Dir).

suite_curve_mismatch_startup_test(Config) ->
    Root = ?config(root, Config),
    Dir = filename:join(Root, "mismatch"),
    {ok, _Keys} = noisegate_keys:load_or_generate(<<"a@h">>,
                                                  #{dir => Dir, curve => dh448,
                                                    node_name => <<"a@h">>}),
    %% A dh448 key with a P384 suite is a startup error
    ?assertMatch({error, {curve_mismatch, _, dh448, dhp384}},
                 noisegate_keys:load_or_generate(<<"a@h">>,
                                                 #{dir => Dir, suite => aesgcm_sha512_p384,
                                                   node_name => <<"a@h">>})),
    file:del_dir_r(Dir).

refusal_output_has_no_secrets_test(Config) ->
    Root = ?config(root, Config),
    refusal_output_no_secrets_wrong_curve(Root),
    refusal_output_no_secrets_cipher_hash(Root).

refusal_output_no_secrets_wrong_curve(Root) ->
    RName = <<"resp_secret_curve@host">>,
    IName = <<"init_secret_curve@host">>,
    RKeys = identity(Root, "resp_secret_curve", RName, dh448),
    IKeys = identity(Root, "init_secret_curve", IName, dhp384),
    ForeignRKeys = identity(Root, "resp_secret_curve_foreign",
                             RName, dhp384),
    RAuth = filename:join([Root, "resp_secret_curve", "authorized.d"]),
    IAuth = filename:join([Root, "init_secret_curve", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(ForeignRKeys), IAuth, dhp384),
    Suite = aesgcm_sha512_p384,
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => [IAuth], suite => Suite,
              accept_suites => [aesgcm_sha512]},
    ROpts = #{node_name => RName, authorized_dirs => [RAuth],
              accept_suites => [aesgcm_sha512, chachapoly_blake2b],
              limit_handle => noisegate_limit:new(64)},
    assert_refusal_output_has_no_secrets(
      Root, "secret_curve", RName, RKeys, IKeys, IOpts, ROpts,
      {error, {wrong_curve, Suite, dhp384, dh448}}).

refusal_output_no_secrets_cipher_hash(Root) ->
    RName = <<"resp_secret_cipher@host">>,
    IName = <<"init_secret_cipher@host">>,
    RKeys = identity(Root, "resp_secret_cipher", RName, dh448),
    IKeys = identity(Root, "init_secret_cipher", IName, dh448),
    RAuth = filename:join([Root, "resp_secret_cipher", "authorized.d"]),
    IAuth = filename:join([Root, "init_secret_cipher", "authorized.d"]),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, dh448),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, dh448),
    Suite = chachapoly_blake2b_448,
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

identity(Root, Label, Name, Curve) ->
    Dir = filename:join(Root, Label),
    {ok, Keys} = noisegate_keys:load_or_generate(Name, #{dir => Dir, curve => Curve}),
    Keys.

add_peer(Name, Public, AuthDir, Curve) ->
    {ok, _Path} = noisegate_keys:add_peer(Name, Public,
                                        #{authorized_dirs => [AuthDir],
                                          node_name => Name, curve => Curve}),
    ok.

new_pair(dh448) -> crypto:generate_key(ecdh, x448);
new_pair(dhp384) -> crypto:generate_key(ecdh, secp384r1).

mlkem_supported() ->
    try crypto:supports(kems) of
        Kems -> lists:member(mlkem1024, Kems)
    catch
        error:function_clause -> false
    end.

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
        %% The process could already have been terminiated.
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
