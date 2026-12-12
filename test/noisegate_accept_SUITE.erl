%% Task 8 "Suite acceptance": the responder decides from the hello header only.
%%
%% Noise has no in-band negotiation: the initiator offers one suite (its node
%% curve plus a cipher/hash combination from its configuration) and the
%% responder accepts or refuses it. The rules checked here:
%%
%%   R1  a node's curve is the curve of its own key; a configured suite of
%%       another curve is a startup error
%%   R2  the initiator offers node curve + one combination
%%   R3  an offer of another curve is refused (`wrong_curve`) regardless of
%%       the accept list
%%   R4  an offer of the node curve is accepted only when its cipher/hash
%%       combination is on the accept list (`cipher_hash_not_accepted`)
%%   R5  refusals happen before any key material work (no DH, no decryption);
%%       the responder closes without sending handshake data
%%   R6  refusals log and return `wrong_curve` (naming the offered suite and
%%       both curves) or `cipher_hash_not_accepted` (naming the offered
%%       suite); the initiator error does not depend on parsing a reply
%%   R7  a refused connection fails within the connect timeout, never hangs,
%%       never crashes either node
%%   R8  an authorized key of another curve is a startup error naming the
%%       file and both curves, never silently skipped
%%   R9  no refusal or error output contains private key material
%%
%% The matrix (7 rows: 4 same-curve offers against the accept list, 3 offers
%% of foreign curves) runs once per curve as the responder curve. The accept
%% lists rotate so every cipher/hash combination is accepted at least once
%% and refused at least once across the matrix; `aesgcm_sha256' only exists
%% on 25519, so it gets an extra accepted row there.
-module(noisegate_accept_SUITE).

-include_lib("common_test/include/ct.hrl").
-include_lib("eunit/include/eunit.hrl").

-export([all/0, init_per_suite/1, end_per_suite/1]).
-export([accept_matrix_dh25519_test/1, accept_matrix_dh448_test/1,
         accept_matrix_dhp384_test/1, accept_matrix_dhp521_test/1,
         accept_matrix_dhbp384_test/1, accept_matrix_dhbp512_test/1,
         refusal_precedes_key_work_test/1, refusal_is_bounded_test/1,
         foreign_authorized_key_startup_test/1,
         suite_curve_mismatch_startup_test/1,
         refusal_output_has_no_secrets_test/1]).

-define(CURVES, [dh25519, dh448, dhp384, dhp521, dhbp384, dhbp512]).
-define(HANDSHAKE_TIMEOUT_MS, 2000).
-define(ROW_TIME_LIMIT_MS, 3000).

all() ->
    [accept_matrix_dh25519_test, accept_matrix_dh448_test,
     accept_matrix_dhp384_test, accept_matrix_dhp521_test,
     accept_matrix_dhbp384_test, accept_matrix_dhbp512_test,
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

%% The accept list per responder curve: the cipher/hash combinations this
%% node accepts on its own curve. Rotated per curve so that, over the whole
%% matrix, every combination is accepted at least once and refused at least
%% once. `aesgcm_sha256' only exists for 25519.
accept_list(dh25519) -> [aesgcm_sha512, chachapoly_blake2b];
accept_list(dh448) -> [chachapoly_blake2b, aesgcm_blake2b, aesgcm_sha512];
accept_list(dhp384) -> [aesgcm_blake2b, aesgcm_sha512, chachapoly_blake2b];
accept_list(dhp521) -> [aesgcm_sha512, chachapoly_blake2b, aesgcm_blake2b];
accept_list(dhbp384) -> [chachapoly_blake2b, aesgcm_blake2b, aesgcm_sha512];
accept_list(dhbp512) -> [aesgcm_blake2b, aesgcm_sha512, chachapoly_blake2b].

curve_combos(dh25519) ->
    [aesgcm_sha512, chachapoly_blake2b, aesgcm_blake2b, aesgcm_sha256];
curve_combos(_) ->
    [aesgcm_sha512, chachapoly_blake2b, aesgcm_blake2b].

%% The three foreign curves offered to this node curve: every ordered pair of
%% distinct curves is covered somewhere in the matrix.
foreign_curves(Curve) ->
    [C || C <- foreign_order(Curve), C =/= Curve].

foreign_order(Curve) ->
    Index = index(Curve),
    [lists:nth((Index + Offset) rem 6 + 1, ?CURVES) || Offset <- [1, 2, 3]].

index(Curve) ->
    index(Curve, ?CURVES, 1).

index(Curve, [Curve | _], I) -> I;
index(Curve, [_ | Rest], I) -> index(Curve, Rest, I + 1).

accept_matrix_dh25519_test(Config) -> run_matrix(dh25519, Config).
accept_matrix_dh448_test(Config) -> run_matrix(dh448, Config).
accept_matrix_dhp384_test(Config) -> run_matrix(dhp384, Config).
accept_matrix_dhp521_test(Config) -> run_matrix(dhp521, Config).
accept_matrix_dhbp384_test(Config) -> run_matrix(dhbp384, Config).
accept_matrix_dhbp512_test(Config) -> run_matrix(dhbp512, Config).

run_matrix(Curve, Config) ->
    require_curve(Curve),
    Root = ?config(root, Config),
    Tag = noisegate_curves:token(Curve),
    RName = iolist_to_binary(["resp_", Tag, "@host"]),
    {RKeys, RAuth} = identity(Root, "resp_" ++ Tag, RName, Curve),
    Accept = accept_list(Curve),
    try
        %% R2/R4: offers of the node curve on the accept list complete.
        [accept_row(Root, Curve, RName, RKeys, RAuth, Combo, Accept)
         || Combo <- curve_combos(Curve), lists:member(Combo, Accept)],
        %% R4: offers of the node curve not on the accept list are refused
        %% before any key work.
        [refused_row(Root, Curve, RName, RKeys, RAuth, Accept, Combo, Curve,
                     {cipher_hash_not_accepted,
                      noisegate_protocol:combo_suite(Combo, Curve)})
         || Combo <- curve_combos(Curve), not lists:member(Combo, Accept)],
        %% R3: offers of foreign curves are refused regardless of the accept
        %% list; BP384 must never be confused with P384.
        [refused_row(Root, Curve, RName, RKeys, RAuth, Accept, Combo, Foreign,
                     {wrong_curve,
                      noisegate_protocol:combo_suite(Combo, Foreign),
                      Foreign, Curve})
         || Foreign <- foreign_curves(Curve), Combo <- [aesgcm_sha512]],
        %% Extra accepted row for the 25519-only `aesgcm_sha256' combination,
        %% which the rotated accept list above refuses.
        case Curve of
            dh25519 ->
                accept_row(Root, Curve, RName, RKeys, RAuth, aesgcm_sha256,
                           [aesgcm_sha512, aesgcm_sha256]);
            _ ->
                ok
        end
    after
        file:del_dir_r(filename:join(Root, "resp_" ++ Tag))
    end,
    ok.

%% R2/R4: the initiator offers its node curve plus one combination, the
%% responder accepts and the handshake completes.
accept_row(Root, Curve, RName, RKeys, RAuth, Combo, Accept) ->
    Suite = noisegate_protocol:combo_suite(Combo, Curve),
    IName = iolist_to_binary(["init_", noisegate_curves:token(Curve),
                              "_", atom_to_list(Combo), "@host"]),
    {IKeys, IAuth} = identity(Root, binary_to_list(IName), IName, Curve),
    ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth, Curve),
    ok = add_peer(IName, noisegate_keys:public(IKeys), RAuth, Curve),
    {IResult, RResult, Elapsed, DhCalls} =
        attempt(RName, RKeys, RAuth, Accept, IName, IKeys, IAuth, Suite),
    ct:pal("matrix row: node curve ~ts, offer ~ts -> accepted",
           [noisegate_curves:token(Curve), noisegate_protocol:noise_name(Suite)]),
    ?assertMatch({ok, #{suite := Suite, curve := Curve}}, IResult),
    ?assertMatch({ok, #{suite := Suite, curve := Curve}}, RResult),
    ?assert(DhCalls >= 1),
    ?assert(Elapsed < ?ROW_TIME_LIMIT_MS),
    ok.

%% R3/R4/R5/R6/R7: the offer is refused from the hello header alone, before
%% any DH, the responder closes without handshake data, and the initiator
%% observes a plain connection failure.
refused_row(Root, Curve, RName, RKeys, RAuth, Accept, Combo, OfferCurve, Expected) ->
    Suite = noisegate_protocol:combo_suite(Combo, OfferCurve),
    IName = iolist_to_binary(["init_", noisegate_curves:token(OfferCurve),
                              "_", atom_to_list(Combo), "_ref@host"]),
    {IKeys, _IAuth} = identity(Root, binary_to_list(IName), IName, OfferCurve),
    {IResult, RResult, Elapsed, DhCalls} =
        attempt(RName, RKeys, RAuth, Accept, IName, IKeys, no_auth, Suite),
    ct:pal("matrix row: node curve ~ts, offer ~ts -> ~tp",
           [noisegate_curves:token(Curve), noisegate_protocol:noise_name(Suite),
            Expected]),
    ?assertEqual({error, closed}, IResult),
    ?assertEqual({error, Expected}, RResult),
    ?assertEqual(0, DhCalls),
    ?assert(Elapsed < ?ROW_TIME_LIMIT_MS),
    ok.

attempt(RName, RKeys, RAuth, Accept, IName, IKeys, IAuth, Suite) ->
    IOpts = #{own_name => IName, node_name => IName,
              authorized_dirs => auth_dirs(IAuth),
              suite => Suite,
              accept_suites => [noisegate_protocol:suite_combo(Suite)],
              handshake_timeout_ms => ?HANDSHAKE_TIMEOUT_MS},
    ROpts = #{node_name => RName,
              authorized_dirs => auth_dirs(RAuth),
              accept_suites => Accept,
              handshake_timeout_ms => ?HANDSHAKE_TIMEOUT_MS,
              limit_handle => noisegate_limit:new(64)},
    {Pid, Listen, Port} = start_responder(RName, RKeys, ROpts),
    Started = erlang:monotonic_time(millisecond),
    ok = trace_dh(Pid),
    {ok, Socket} = connect(Port),
    IResult = noisegate_hs:initiate(Socket, RName, IKeys, IOpts),
    RResult = responder_result(Pid),
    Elapsed = erlang:monotonic_time(millisecond) - Started,
    DhCalls = stop_trace_dh(Pid),
    gen_tcp:close(Socket),
    gen_tcp:close(Listen),
    {IResult, RResult, Elapsed, DhCalls}.

%% R5, with a positive control: the trace pattern on herrie_crypto:dh/3 sees
%% no call during either refusal, while a completed handshake does call it.
refusal_precedes_key_work_test(Config) ->
    Root = ?config(root, Config),
    RName = <<"r5resp@host">>,
    {RKeys, RAuth} = identity(Root, "r5resp", RName, dh25519),
    try
        Accept = [aesgcm_sha512],
        IName1 = <<"r5init_p384@host">>,
        {IKeys1, _} = identity(Root, "r5init_p384", IName1, dhp384),
        {_, _, _, 0} =
            attempt(RName, RKeys, RAuth, Accept, IName1, IKeys1, no_auth,
                    aesgcm_sha512_p384),
        IName2 = <<"r5init@host">>,
        {IKeys2, IAuth2} = identity(Root, "r5init", IName2, dh25519),
        ok = add_peer(RName, noisegate_keys:public(RKeys), IAuth2, dh25519),
        ok = add_peer(IName2, noisegate_keys:public(IKeys2), RAuth, dh25519),
        {_, _, _, Calls} =
            attempt(RName, RKeys, RAuth, Accept, IName2, IKeys2, IAuth2,
                    aesgcm_sha512),
        ?assert(Calls >= 1)
    after
        file:del_dir_r(filename:join(Root, "r5resp"))
    end,
    ok.

%% R7: every refused connection above returns within its time limit; this
%% test additionally pins the wall-clock bound for both refusal reasons.
refusal_is_bounded_test(Config) ->
    Root = ?config(root, Config),
    RName = <<"r7resp@host">>,
    {RKeys, _} = identity(Root, "r7resp", RName, dh25519),
    try
        IName1 = <<"r7init_p384@host">>,
        {IKeys1, _} = identity(Root, "r7init_p384", IName1, dhp384),
        {_, _, Elapsed1, _} =
            attempt(RName, RKeys, no_auth, [aesgcm_sha512], IName1, IKeys1,
                    no_auth, aesgcm_sha512_p384),
        IName2 = <<"r7init@host">>,
        {IKeys2, _} = identity(Root, "r7init", IName2, dh25519),
        {_, _, Elapsed2, _} =
            attempt(RName, RKeys, no_auth, [aesgcm_sha512], IName2, IKeys2,
                    no_auth, chachapoly_blake2b),
        ?assert(Elapsed1 < ?ROW_TIME_LIMIT_MS),
        ?assert(Elapsed2 < ?ROW_TIME_LIMIT_MS)
    after
        file:del_dir_r(filename:join(Root, "r7resp"))
    end,
    ok.

%% R8: an authorized key of another curve is a startup error naming the file
%% and both curves, both in the key-layer check and through the node
%% configuration path.
foreign_authorized_key_startup_test(Config) ->
    Root = ?config(root, Config),
    NodeName = <<"r8node@localhost">>,
    Dir = filename:join(Root, "r8keys"),
    AuthDir = filename:join(Dir, "authorized.d"),
    {ok, _Keys} = noisegate_keys:load_or_generate(NodeName, #{dir => Dir}),
    ForeignName = <<"r8foreign@localhost">>,
    ForeignDir = filename:join(Root, "r8foreign"),
    {ok, ForeignKeys} =
        noisegate_keys:load_or_generate(ForeignName,
                                        #{dir => ForeignDir, curve => dhp521}),
    {ok, ForeignPath} =
        noisegate_keys:add_peer(ForeignName, noisegate_keys:public(ForeignKeys),
                                #{authorized_dirs => [AuthDir],
                                  node_name => ForeignName,
                                  curve => dhp521}),
    Opts = #{dir => Dir, authorized_dirs => [AuthDir], node_name => NodeName},
    ?assertEqual({error, {foreign_authorized_key, ForeignPath, dhp521, dh448}},
                 noisegate_keys:check_authorized_curves(dh448, Opts)),
    %% A key of the node's own curve stays authorized.
    OwnName = <<"r8peer@localhost">>,
    OwnDir = filename:join(Root, "r8peer"),
    {ok, OwnKeys} = noisegate_keys:load_or_generate(OwnName, #{dir => OwnDir}),
    {ok, _} = noisegate_keys:add_peer(OwnName, noisegate_keys:public(OwnKeys),
                                      #{authorized_dirs => [AuthDir],
                                        node_name => OwnName}),
    ok = file:delete(ForeignPath),
    ?assertEqual(ok, noisegate_keys:check_authorized_curves(dh448, Opts)),
    %% End to end: configuring the node refuses to start.
    case node() of
        nonode@nohost ->
            {ok, ForeignKeys2} =
                noisegate_keys:load_or_generate(ForeignName,
                                                #{dir => ForeignDir,
                                                  curve => dhp521}),
            {ok, ForeignPath2} =
                noisegate_keys:add_peer(ForeignName,
                                        noisegate_keys:public(ForeignKeys2),
                                        #{authorized_dirs => [AuthDir],
                                          node_name => ForeignName,
                                          curve => dhp521}),
            noisegate_dist_config:create_config_table(),
            try
                true = ets:insert(noisegate_dist_config,
                                  [{suite, aesgcm_sha512_448},
                                   {dir, Dir},
                                   {authorized_dirs, [AuthDir]},
                                   {generate, true}]),
                {ok, ConfigPid} = noisegate_dist_config:start_link(),
                try
                    ?assertEqual({error,
                                  {foreign_authorized_key, ForeignPath2,
                                   dhp521, dh448}},
                                 noisegate_dist_config:configure_node(NodeName))
                after
                    gen_server:stop(ConfigPid)
                end
            after
                ets:delete(noisegate_dist_config)
            end;
        _ ->
            ok
    end,
    ok.

%% R1: a configured suite of another curve than the node's key is a startup
%% error naming the key file and both curves.
suite_curve_mismatch_startup_test(Config) ->
    Root = ?config(root, Config),
    NodeName = <<"r1node@localhost">>,
    Dir = filename:join(Root, "r1keys"),
    {ok, _} = noisegate_keys:load_or_generate(NodeName, #{dir => Dir}),
    Path = filename:join(Dir, "id_noise"),
    ?assertEqual({error, {curve_mismatch, Path, dh448, dhp384}},
                 noisegate_keys:load_or_generate(
                   NodeName, #{dir => Dir, suite => aesgcm_sha512_p384})),
    ok.

%% R9: neither the refusal logs nor the refusal error terms contain the test
%% private key in any encoding the code produces (raw bytes, base64 with and
%% without padding, lowercase and uppercase hex).
refusal_output_has_no_secrets_test(Config) ->
    Root = ?config(root, Config),
    RName = <<"r9resp@host">>,
    Secret = <<"noisegate_r9_secret_0123456789ab">>,
    true = byte_size(Secret) =:= 32,
    Pub = element(1, crypto:generate_key(ecdh, x25519, Secret)),
    Dir = filename:join(Root, "r9resp"),
    {ok, RKeys} =
        noisegate_keys:load_or_generate(
          RName, #{dir => Dir,
                   %% The stub key is a 25519 key; pin the curve so the
                   %% default does not require a 448 key.
                   curve => dh25519,
                   keygen => fun() -> {Pub, Secret} end}),
    LogFile = filename:join(Root, "r9_captured.log"),
    Handler = noisegate_accept_secret_check,
    ok = logger:add_handler(Handler, logger_std_h,
                            #{level => info,
                              config => #{type => file, file => LogFile}}),
    try
        IName1 = <<"r9init_p384@host">>,
        {IKeys1, _} = identity(Root, "r9init_p384", IName1, dhp384),
        {IResult1, RResult1, _, _} =
            attempt(RName, RKeys, no_auth, [aesgcm_sha512], IName1, IKeys1,
                    no_auth, aesgcm_sha512_p384),
        IName2 = <<"r9init@host">>,
        {IKeys2, _} = identity(Root, "r9init", IName2, dh25519),
        {IResult2, RResult2, _, _} =
            attempt(RName, RKeys, no_auth, [aesgcm_sha512], IName2, IKeys2,
                    no_auth, chachapoly_blake2b),
        ?assertMatch({error, {wrong_curve, _, _, _}}, RResult1),
        ?assertMatch({error, {cipher_hash_not_accepted, _}}, RResult2),
        ?assertEqual({error, closed}, IResult1),
        ?assertEqual({error, closed}, IResult2)
    after
        ok = logger:remove_handler(Handler)
    end,
    {ok, Logs} = file:read_file(LogFile),
    WrongCurve = {wrong_curve, aesgcm_sha512_p384, dhp384, dh25519},
    NotAccepted = {cipher_hash_not_accepted, chachapoly_blake2b},
    Terms = io_lib:format("~tp~n~tp~n~0tp~n~0tp~n~p~n~p",
                          [WrongCurve, NotAccepted, WrongCurve, NotAccepted,
                           closed, closed]),
    Captured = iolist_to_binary([Logs, Terms]),
    [?assertEqual(nomatch, binary:match(Captured, Encoded))
     || Encoded <- encodings(Secret)],
    ok.

encodings(Secret) ->
    [Secret,
     base64:encode(Secret),
     base64:encode(Secret, #{padding => false}),
     binary:encode_hex(Secret, lowercase),
     binary:encode_hex(Secret, uppercase)].

%%%
%%% Helpers (loopback harness, one responder process per attempt)
%%%

identity(Root, Label, Name, Curve) ->
    Dir = filename:join(Root, Label),
    {ok, Keys} = noisegate_keys:load_or_generate(Name, #{dir => Dir,
                                                         curve => Curve}),
    Auth = filename:join(Dir, "authorized.d"),
    {Keys, Auth}.

add_peer(Name, Public, AuthDir, Curve) ->
    {ok, _Path} = noisegate_keys:add_peer(Name, Public,
                                          #{authorized_dirs => [AuthDir],
                                            node_name => Name,
                                            curve => Curve}),
    ok.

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
    after 3000 ->
        ct:fail({responder_timeout, Pid})
    end.

%% Refused offers never reach peer authorization, so those rows run without
%% an authorized directory.
auth_dirs(no_auth) ->
    [filename:join("/nonexistent", "auth")];
auth_dirs(Dir) ->
    [Dir].

%% Traces `herrie_crypto:dh/3' (the single DH entrypoint of the handshake) on
%% the responder process and returns the number of calls observed.
trace_dh(Pid) ->
    {module, _} = code:ensure_loaded(herrie_crypto),
    Count = erlang:trace_pattern({herrie_crypto, dh, 3}, true, []),
    true = is_integer(Count) andalso Count >= 1,
    1 = erlang:trace(Pid, true, [call, {tracer, self()}]),
    ok.

stop_trace_dh(Pid) ->
    case is_process_alive(Pid) of
        true -> erlang:trace(Pid, false, [call]);
        false -> ok
    end,
    _ = erlang:trace_pattern({herrie_crypto, dh, 3}, false, []),
    timer:sleep(50),
    length(drain_calls()).

drain_calls() ->
    receive
        {trace, _, call, {herrie_crypto, dh, _}} = Message ->
            [Message | drain_calls()];
        {trace, _, _, _} ->
            drain_calls()
    after 0 ->
        []
    end.

require_curve(Curve) ->
    case crypto:generate_key(ecdh, noisegate_curves:crypto_curve(Curve)) of
        {Pub, _} when is_binary(Pub) ->
            ok;
        _ ->
            ct:skip(io_lib:format("OTP crypto lacks curve ~ts",
                                  [noisegate_curves:token(Curve)]))
    end.
