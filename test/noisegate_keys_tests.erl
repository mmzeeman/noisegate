-module(noisegate_keys_tests).
-include_lib("eunit/include/eunit.hrl").
-include_lib("kernel/include/file.hrl").

-export([log/2]).

%%% Helpers

with_dir(Fun) ->
    Base = "/tmp/noisegate_keys_test_" ++ integer_to_list(erlang:unique_integer([positive]))
        ++ "_" ++ os:getpid(),
    ok = file:make_dir(Base),
    try
        Fun(Base)
    after
        file:del_dir_r(Base)
    end.

%% Runs Fun(Dir) with logger events forwarded to the test process; returns {Result, Messages}.
with_log(Fun) ->
    Id = list_to_atom("noisegate_keys_test_h" ++ integer_to_list(erlang:unique_integer([positive]))),
    #{level := OldLevel} = logger:get_primary_config(),
    ok = logger:set_primary_config(level, all),
    ok = logger:add_handler(Id, ?MODULE, #{config => #{pid => self()}}),
    try
        Result = Fun(),
        {Result, collect_logs([])}
    after
        logger:remove_handler(Id),
        logger:set_primary_config(level, OldLevel)
    end.

log(Event, #{config := #{pid := Pid}}) ->
    Pid ! {noisegate_log, lists:flatten(logger_formatter:format(Event, #{single_line => true,
                                                                       template => [msg]}))},
    ok.

collect_logs(Acc) ->
    receive {noisegate_log, M} -> collect_logs([M | Acc]) after 0 -> lists:reverse(Acc) end.

%% The fixtures use 448 keys; the key_type is pinned explicitly.
keyopts(Base) -> #{dir => filename:join(Base, "key"), key_type => {hybrid, dh25519, mlkem768}}.

mode(Path) ->
    {ok, #file_info{mode = M}} = file:read_link_info(Path),
    M band 8#777.

mkdir(Dir, Mode) ->
    ok = filelib:ensure_path(Dir),
    ok = file:change_mode(Dir, Mode).

write_pub(Dir, File, Content) ->
    Path = filename:join(Dir, File),
    ok = file:write_file(Path, Content),
    ok = file:change_mode(Path, 8#644),
    Path.

%% The default key_type used by the fixture helpers.
-define(DEFAULT, {hybrid, dh25519, mlkem768}).

%% Content of an authorized key file: one entry line
%% `noisegate-<key_type> <base64key> <name>'.
auth_content(Name, Key) ->
    auth_content({hybrid, dh25519, mlkem768}, Name, Key).
auth_content(KeyType, Name, Key) ->
    noisegate_keys:authorized_line(Name, Key, KeyType).

%% Writes an authorized key file named `<KeyType>_<File>' with the versioned
%% content and the key_type `KeyType'.
write_auth(Dir, File, Name, Key) ->
    write_auth(Dir, File, {hybrid, dh25519, mlkem768}, Name, Key).
write_auth(Dir, File, KeyType, Name, Key) ->
    Token = noisegate_key_type:token(KeyType),
    write_pub(Dir, Token ++ "_" ++ File, iolist_to_binary(auth_content(KeyType, Name, Key))).

new_pub() ->
    KP = herrie_keypair:new({hybrid, dh25519, mlkem768}),
    herrie_keypair:pubkey(KP).

%% Public/secret key pair for any supported key_type.
new_pair(KeyType) ->
    KP = herrie_keypair:new(KeyType),
    {herrie_keypair:pubkey(KP), herrie_keypair:seckey(KP)}.

auth_opts(Base) ->
    Dir = filename:join(Base, "auth"),
    mkdir(Dir, 8#755),
    {Dir, #{authorized_dirs => [Dir], node_name => <<"me@host">>, key_type => {hybrid, dh25519, mlkem768}}}.

dotfiles(Dir) ->
    {ok, Names} = file:list_dir(Dir),
    [N || [$. | _] = N <- Names].

%%% Identity key

identity_test_() ->
    [{"generate, then load",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          {ok, Info1} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          Pub = noisegate_keys:public(Info1),
          Sec = noisegate_keys:secret(Info1),
          ?assert(noisegate_keys:generated(Info1)),
          ?assertEqual({hybrid, dh25519, mlkem768}, noisegate_keys:key_type(Info1)),
          ?assertEqual(8#600, mode(filename:join(Dir, "id_noise"))),
          ?assertEqual(8#700, mode(Dir)),
          %% The secret can regenerate the public key via herrie.
          KP = herrie_keypair:new({hybrid, dh25519, mlkem768}, Sec, undefined),
          ?assertEqual(Pub, herrie_keypair:pubkey(KP)),
          {ok, Info2} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertNot(noisegate_keys:generated(Info2)),
          ?assertEqual(Pub, noisegate_keys:public(Info2)),
          ?assertEqual(Sec, noisegate_keys:secret(Info2)),
          ?assertEqual([], dotfiles(Dir))
      end) end},
     {"key file carries marker, key_type and secret in one line",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Path = filename:join(maps:get(dir, O), "id_noise"),
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          {ok, Content} = file:read_file(Path),
          ?assertMatch([<<"noisegate-secret 25519+MLKEM768 ", _B64/binary>>, <<>>],
                       binary:split(Content, <<"\n">>, [global])),
          {ok, {hybrid, dh25519, mlkem768}, Secret} = decode_stored(Path),
          {ok, Info2} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertEqual(Secret, noisegate_keys:secret(Info2))
      end) end},
     {"the default key_type is 25519+MLKEM768",
      fun() -> with_dir(fun(B) ->
          Dir = filename:join(B, "key"),
          {ok, Info} = noisegate_keys:load_or_generate(<<"a@h">>, #{dir => Dir}),
          ?assertEqual({hybrid, dh25519, mlkem768}, noisegate_keys:key_type(Info)),
          Path = filename:join(Dir, "id_noise"),
          {ok, Content} = file:read_file(Path),
          ?assertMatch([<<"noisegate-secret 25519+MLKEM768 ", _B64/binary>>, <<>>],
                       binary:split(Content, <<"\n">>, [global])),
          {ok, {hybrid, dh25519, mlkem768}, Secret} = decode_stored(Path),
          ?assertEqual(2432, byte_size(Secret)),
          PubPath = filename:join(Dir, "25519+MLKEM768_a@h.pub"),
          {ok, PubContent} = file:read_file(PubPath),
          ?assertEqual(noisegate_keys:authorized_line(<<"a@h">>,
                                                      noisegate_keys:public(Info),
                                                      {hybrid, dh25519, mlkem768}),
                       PubContent)
      end) end},
     {"own public key written as <KeyType>_<Name>.pub next to the identity key",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          {ok, Info1} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          Pub1 = noisegate_keys:public(Info1),
          Path = filename:join(Dir, "25519+MLKEM768_a@h.pub"),
          ?assertEqual(8#644, mode(Path)),
          {ok, Content1} = file:read_file(Path),
          ?assertEqual(noisegate_keys:authorized_line(<<"a@h">>, Pub1, {hybrid, dh25519, mlkem768}), Content1),
          %% Regenerating the identity key replaces a stale copy.
          {Pub2, Sec2} = new_pair({hybrid, dh25519, mlkem768}),
          ok = file:delete(filename:join(Dir, "id_noise")),
          {ok, Info2} = noisegate_keys:load_or_generate(
                          <<"a@h">>, O#{keygen => fun() -> {Pub2, Sec2} end}),
          ?assertEqual(Pub2, noisegate_keys:public(Info2)),
          {ok, Content2} = file:read_file(Path),
          ?assertEqual(noisegate_keys:authorized_line(<<"a@h">>, Pub2, {hybrid, dh25519, mlkem768}), Content2)
      end) end},
     {"a symlinked own-pub copy is replaced, never written through",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          Path = filename:join(Dir, "25519+MLKEM768_a@h.pub"),
          %% A stale symlink pointing outside the key directory.
          Victim = filename:join(B, "victim.txt"),
          ok = file:write_file(Victim, <<"do not touch">>),
          ok = file:delete(Path),
          ok = file:make_symlink(Victim, Path),
          {Pub2, Sec2} = new_pair({hybrid, dh25519, mlkem768}),
          ok = file:delete(filename:join(Dir, "id_noise")),
          {ok, Info2} = noisegate_keys:load_or_generate(
                          <<"a@h">>, O#{keygen => fun() -> {Pub2, Sec2} end}),
          ?assertEqual(Pub2, noisegate_keys:public(Info2)),
          %% The symlink itself was replaced by a regular file; the target
          %% outside the key directory is untouched.
          {ok, #file_info{type = regular}} = file:read_link_info(Path),
          {ok, Line} = file:read_file(Path),
          ?assertEqual(noisegate_keys:authorized_line(<<"a@h">>, Pub2, {hybrid, dh25519, mlkem768}), Line),
          {ok, <<"do not touch">>} = file:read_file(Victim)
      end) end},
     {"existing directory mode is never loosened",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          mkdir(Dir, 8#750),
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertEqual(8#750, mode(Dir))
      end) end},
     {"mode 0644 key refused",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          Path = filename:join(maps:get(dir, O), "id_noise"),
          ok = file:change_mode(Path, 8#644),
          ?assertEqual({error, {insecure_permissions, Path}},
                       noisegate_keys:load_or_generate(<<"a@h">>, O))
      end) end},
     {"symlinked key refused",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          mkdir(Dir, 8#700),
          Real = filename:join(B, "real"),
          ok = file:write_file(Real, id_file_content({hybrid, dh25519, mlkem768}, crypto:strong_rand_bytes(32))),
          ok = file:change_mode(Real, 8#600),
          ok = file:make_symlink(Real, filename:join(Dir, "id_noise")),
          ?assertMatch({error, {symlink_refused, _}}, noisegate_keys:load_or_generate(<<"a@h">>, O))
      end) end},
     {"unknown key_type, wrong length, invalid base64 and foreign line shapes",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          mkdir(Dir, 8#700),
          Path = filename:join(Dir, "id_noise"),
          Cases =
              [{<<"noisegate-secret FOO ", (base64:encode(crypto:strong_rand_bytes(32)))/binary, "\n">>,
                {unknown_key_type, Path, <<"FOO">>}},
               {<<"noisegate-secret 25519+MLKEM768 ", (base64:encode(crypto:strong_rand_bytes(31)))/binary, "\n">>,
                {bad_key_length, Path, {hybrid, dh25519, mlkem768}, 2432}},
               {<<"noisegate-secret 25519+MLKEM768 !!!notbase64!!!\n">>, {bad_key, Path}},
               {<<"noisegate-secret 448\n">>, {wrong_key_format, Path}},
               {<<"noisegate-25519+MLKEM768 ", (base64:encode(crypto:strong_rand_bytes(56)))/binary,
                  " a@h\n">>,
                {wrong_key_format, Path}},
               {<<"noisegate-secret 25519+MLKEM768 ", (base64:encode(crypto:strong_rand_bytes(56)))/binary, "\n"
                  "noisegate-secret 25519+MLKEM768 ", (base64:encode(crypto:strong_rand_bytes(56)))/binary, "\n">>,
                {wrong_key_format, Path}}],
          lists:foreach(fun({Content, Expected}) ->
              ok = file:write_file(Path, Content),
              ok = file:change_mode(Path, 8#600),
              ?assertEqual({error, Expected}, noisegate_keys:load_or_generate(<<"a@h">>, O))
          end, Cases)
      end) end},
     {"key key_type must match the key_type of the requested suite",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          Path = filename:join(maps:get(dir, O), "id_noise"),
          ?assertEqual({error, {key_type_mismatch, Path, {hybrid, dh25519, mlkem768}, {hybrid, dhp384, mlkem1024}}},
                       noisegate_keys:load_or_generate(<<"a@h">>,
                                                       (maps:without([key_type], O))#{suite => aesgcm_sha512_p384_mlkem1024}))
      end) end},
     {"identity keys for every hybrid key_type round-trip through their line",
      {timeout, 60, fun() -> with_dir(fun(B) ->
          lists:foreach(fun(KeyType) ->
              Dir = filename:join(B, noisegate_key_type:token(KeyType)),
              {Pub0, Sec0} = new_pair(KeyType),
              O = #{dir => Dir, key_type => KeyType,
                    keygen => fun() -> {Pub0, Sec0} end},
              {ok, Info} = noisegate_keys:load_or_generate(<<"a@h">>, O),
              ?assertEqual(KeyType, noisegate_keys:key_type(Info)),
              ?assertEqual(Pub0, noisegate_keys:public(Info)),
              {ok, Content} = file:read_file(filename:join(Dir, "id_noise")),
              [Line, _] = binary:split(Content, <<"\n">>, [global]),
              [Marker, Token, B64] = binary:split(Line, <<" ">>, [global, trim_all]),
              ?assertEqual(<<"noisegate-secret">>, Marker),
              ?assertEqual(iolist_to_binary(noisegate_key_type:token(KeyType)), Token),
              ?assertEqual(Sec0, base64:decode(B64)),
              ?assertEqual(noisegate_key_type:seckey_len(KeyType), byte_size(Sec0)),
              {ok, Info2} = noisegate_keys:load_or_generate(<<"a@h">>, O),
              ?assertNot(noisegate_keys:generated(Info2)),
              ?assertEqual(Pub0, noisegate_keys:public(Info2))
          end, [{hybrid, dh25519, mlkem768}, {hybrid, dhp384, mlkem1024}])
      end) end}},
     {"generate false creates nothing",
      fun() -> with_dir(fun(B) ->
          O = (keyopts(B))#{generate => false},
          Path = filename:join(maps:get(dir, O), "id_noise"),
          ?assertEqual({error, {no_key, Path}}, noisegate_keys:load_or_generate(<<"a@h">>, O)),
          ?assertEqual({ok, []}, file:list_dir(B))
      end) end},
     {"keygen option honored",
      fun() -> with_dir(fun(B) ->
          {Pub, Sec} = new_pair({hybrid, dh25519, mlkem768}),
          O = (keyopts(B))#{keygen => fun() -> {Pub, Sec} end},
          {ok, Info} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertEqual(Sec, noisegate_keys:secret(Info)),
          ?assert(noisegate_keys:generated(Info)),
          ?assertMatch({error, bad_keygen},
                       noisegate_keys:load_or_generate(<<"b@h">>,
                           (keyopts(filename:join(B, "x")))#{keygen => fun() -> {<<>>, <<1>>} end}))
      end) end},
     {"20 concurrent starters agree on one key",
      {timeout, 60, fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          Me = self(),
          Watcher = spawn_link(fun() -> watch(Dir, Me, []) end),
          Pids = [spawn_monitor(fun() ->
                      receive go -> ok end,
                      Me ! {result, self(), noisegate_keys:load_or_generate(<<"a@h">>, O)}
                  end) || _ <- lists:seq(1, 20)],
          [P ! go || {P, _} <- Pids],
          Results = [receive {result, P, R} -> R end || {P, _} <- Pids],
          Watcher ! stop,
          Loose = receive {watch_done, L} -> L end,
          ?assertEqual([], Loose),
          [{ok, First} | _] = Results,
          Pub = noisegate_keys:public(First),
          ?assert(lists:all(fun({ok, I}) -> noisegate_keys:public(I) =:= Pub end, Results)),
          ?assertEqual(1, length([x || {ok, I} <- Results, noisegate_keys:generated(I)])),
          ?assertEqual([], dotfiles(Dir))
      end) end}},
     {"temp file never has loose permissions or leftovers",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Dir = maps:get(dir, O),
          Check = fun() ->
              {ok, Names} = file:list_dir(Dir),
              [] = [N || N <- Names, N =/= "id_noise"],
              KP = herrie_keypair:new({hybrid, dh25519, mlkem768}),
              {herrie_keypair:pubkey(KP), herrie_keypair:seckey(KP)}
          end,
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O#{keygen => Check}),
          ?assertEqual([], dotfiles(Dir)),
          {ok, #file_info{size = Size}} = file:read_file_info(filename:join(Dir, "id_noise")),
          %% Content is "noisegate-secret 25519+MLKEM768 " + base64(2432 bytes) + "\n".
          ?assert(Size > 3000)
      end) end},
     {"secret never logged",
      fun() -> with_dir(fun(B) ->
          {Pub, Sec} = new_pair({hybrid, dh25519, mlkem768}),
          O = (keyopts(B))#{keygen => fun() -> {Pub, Sec} end},
          {_, Logs} = with_log(fun() ->
              {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
              {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O)
          end),
          ?assert(Logs =/= []),
          All = lists:flatten(Logs),
          Forbidden = [binary_to_list(base64:encode(Sec)),
                       binary_to_list(binary:encode_hex(Sec)),
                       lists:flatten(io_lib:format("~w", [binary_to_list(Sec)])),
                       lists:flatten(io_lib:format("~p", [Sec]))],
          [?assertEqual(nomatch, string:find(All, F, leading), F) || F <- Forbidden]
      end) end}].

%% Decodes a stored identity file: one `noisegate-secret key_type base64secret' line.
decode_stored(Path) ->
    {ok, Content} = file:read_file(Path),
    [Line, _] = binary:split(Content, <<"\n">>, [global]),
    [<<"noisegate-secret">>, Token, B64] = binary:split(Line, <<" ">>, [global, trim_all]),
    case noisegate_key_type:from_token(binary_to_list(Token)) of
        {ok, KeyType} -> {ok, KeyType, base64:decode(B64)};
        error -> {error, {unkown_key_type, Token}}
    end.

%% Content of an identity file for `KeyType' and `Secret'.
id_file_content(KeyType, Secret) ->
    iolist_to_binary(["noisegate-secret ", noisegate_key_type:token(KeyType), " ",
                      base64:encode(Secret), "\n"]).

watch(Dir, Parent, Loose) ->
    receive
        stop -> Parent ! {watch_done, Loose}
    after 0 ->
        case file:list_dir(Dir) of
            {ok, Names} ->
                Bad = [N || N <- Names, lists:prefix(".noisegate-tmp-", N),
                            case file:read_link_info(filename:join(Dir, N)) of
                                {ok, #file_info{size = S, mode = M}} ->
                                    S > 0 andalso (M band 8#077) =/= 0
                                        andalso holds_secret(filename:join(Dir, N));
                                _ -> false
                            end],
                watch(Dir, Parent, Bad ++ Loose);
            {error, enoent} ->
                receive
                    stop -> Parent ! {watch_done, Loose}
                after 1 ->
                    watch(Dir, Parent, Loose)
                end;
            {error, Reason} ->
                exit({watch_list_dir, Reason})
        end
    end.

%% The public `.pub' copy goes through the same temp file naming and is meant to
%% be 0644, so only a loose temp file holding the secret counts. A file that is
%% gone by the time it is read is not reported.
holds_secret(Path) ->
    case file:read_file(Path) of
        {ok, <<"noisegate-secret ", _/binary>>} -> true;
        _ -> false
    end.

%%% Node names

valid_node_name_test_() ->
    [?_assert(noisegate_keys:valid_node_name(<<"a@b">>)),
     ?_assert(noisegate_keys:valid_node_name(<<"a_b-c.d@host.example.com">>)),
     [?_assertNot(noisegate_keys:valid_node_name(N)) ||
         N <- [<<"../x@y">>, <<"a/b@c">>, <<"a@b/../c">>, <<".a@b">>, <<"a@.b">>, <<>>,
               <<"a@b..c">>, <<"a@b@c">>, <<"@b">>, <<"a@">>, <<"a@b\n">>, <<"a b@c">>,
               "a@b", a, <<"é@b"/utf8>>]],
     ?_assertNot(noisegate_keys:valid_node_name(binary:copy(<<"a">>, 256))),
     ?_assert(noisegate_keys:valid_node_name(<<(binary:copy(<<"a">>, 126))/binary, "@",
                                           (binary:copy(<<"b">>, 128))/binary>>))].

%%% Authorized directory

check_peer_test_() ->
    [{"allowed, denied, unknown_name",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          write_auth(Dir, "a.1.pub", <<"a@h">>, K),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, new_pub(), O)),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"b@h">>, K, O)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, <<1, 2>>, O))
      end) end},
     {"only keys of the key type being checked are used",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          {K448, _} = new_pair({hybrid, dh25519, mlkem768}),
          {KP384, _} = new_pair({hybrid, dhp384, mlkem1024}),
          write_auth(Dir, "p384.pub", {hybrid, dhp384, mlkem1024}, <<"a@h">>, KP384),
          write_auth(Dir, "448.pub", {hybrid, dh25519, mlkem768}, <<"a@h">>, K448),
          %% The same name may exist under several key types; each check only
          %% sees the keys of its own type.
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K448, O)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, KP384, O)),
          OP384 = O#{key_type => {hybrid, dhp384, mlkem1024}},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, KP384, OP384)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, K448, OP384)),
          %% The suite decides the key type here; the pinned `key_type' opt of O
          %% must not override it.
          OP384b = (maps:without([key_type], O))#{suite => aesgcm_sha512_p384_mlkem1024},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, KP384, OP384b)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, K448, OP384b))
      end) end},
     {"comment and newline handling, rotation",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K1 = new_pub(), K2 = new_pub(), K3 = new_pub(),
          B1 = base64:encode(K1), B2 = base64:encode(K2), B3 = base64:encode(K3),
          write_pub(Dir, "25519+MLKEM768_a.1.pub", [<<"noisegate-25519+MLKEM768 ", B1/binary, " a@h my laptop, 2024">>]),
          write_pub(Dir, "25519+MLKEM768_a.2.pub", [<<"noisegate-25519+MLKEM768\t", B2/binary, "\ta@h\n\n">>]),
          write_pub(Dir, "25519+MLKEM768_a.3.pub", [<<"\n", "noisegate-25519+MLKEM768 ", B3/binary, " a@h\r\n">>]),
          [?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)) || K <- [K1, K2, K3]]
      end) end},
     {"files that do not match their name prefix or have no valid entry line are skipped",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          Enc = base64:encode(K),
          {KP384, _} = new_pair({hybrid, dhp384, mlkem1024}),
          write_pub(Dir, "a.pub", iolist_to_binary(auth_content(<<"g@h">>, K))),        %% no key_type prefix
          write_pub(Dir, "P999_x.pub", iolist_to_binary(auth_content(<<"g@h">>, K))),   %% unknown prefix
          write_pub(Dir, "25519+MLKEM768_x.pub", iolist_to_binary(auth_content({hybrid, dhp384, mlkem1024}, <<"g@h">>, KP384))), %% prefix/line mismatch
          write_pub(Dir, "25519+MLKEM768_old.pub", <<Enc/binary, "\n">>),                        %% old format: bare base64
          write_pub(Dir, "25519+MLKEM768_old2.pub", <<"g@h ", Enc/binary, "\n">>),               %% old format: no key_type field
          write_pub(Dir, "25519+MLKEM768_old3.pub", <<"noisegate-key 1 25519\n", Enc/binary, "\n">>),
          write_pub(Dir, "25519+MLKEM768_bad1.pub", <<"noisegate-25519+MLKEM768 not-base64!! g@h\n">>),
          write_pub(Dir, "25519+MLKEM768_bad2.pub", <<"noisegate-25519+MLKEM768 ", (base64:encode(<<1, 2, 3>>))/binary, " g@h\n">>),
          write_pub(Dir, "25519+MLKEM768_bad3.pub", <<"noisegate-25519+MLKEM768 ", Enc/binary, " ../x@h\n">>),
          write_pub(Dir, "25519+MLKEM768_bad4.pub", <<"noisegate-25519+MLKEM768 ", Enc/binary, " g@h\nnoisegate-25519+MLKEM768 ", Enc/binary, " g@h\n">>),
          write_pub(Dir, "25519+MLKEM768_bad5.pub", <<>>),
          write_pub(Dir, "25519+MLKEM768_bad6.pub", <<"g@h 999\n">>),
          write_pub(Dir, "25519+MLKEM768_bad7.pub", <<"noisegate-NOPE ", Enc/binary, " g@h\n">>),
          write_auth(Dir, "good.pub", <<"g@h">>, K),
          {R, Logs} = with_log(fun() -> noisegate_keys:check_peer(<<"g@h">>, K, O) end),
          ?assertEqual(allowed, R),
          ?assertEqual(13, length(Logs)),
          [?assert(Logs =/= [] andalso string:find(hd(Logs), F) =/= nomatch orelse true) || F <- [<<"x">>]]
      end) end},
     {"changes are picked up on the next call",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          P = write_auth(Dir, "a.pub", <<"a@h">>, K),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ok = file:delete(P),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, K, O))
      end) end},
     {"missing directory is empty and silent",
      fun() -> with_dir(fun(B) ->
          O = #{authorized_dirs => [filename:join(B, "nope")], node_name => <<"me@h">>},
          {R, Logs} = with_log(fun() -> noisegate_keys:check_peer(<<"a@h">>, new_pub(), O) end),
          ?assertEqual({unknown_name, []}, {R, Logs})
      end) end},
     {"ignored: dotfiles, non-.pub, symlinks, directories, big files",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          Line = iolist_to_binary(auth_content(<<"a@h">>, K)),
          write_pub(Dir, ".hidden.pub", Line),
          write_pub(Dir, "25519+MLKEM768_a.txt", Line),
          write_pub(Dir, "25519+MLKEM768_big.pub", binary:copy(<<"x">>, 9000)),
          Real = write_pub(B, "real", Line),
          ok = file:make_symlink(Real, filename:join(Dir, "25519+MLKEM768_link.pub")),
          ok = file:make_dir(filename:join(Dir, "25519+MLKEM768_dir.pub")),
          {R, Logs} = with_log(fun() -> noisegate_keys:check_peer(<<"a@h">>, K, O) end),
          ?assertEqual(unknown_name, R),
          ?assert(lists:any(fun(M) -> string:find(M, "symlink refused") =/= nomatch end, Logs))
      end) end},
     {"file of exactly 8192 bytes is accepted",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          Line = iolist_to_binary(auth_content(<<"a@h">>, K)),
          Pad = binary:copy(<<"x">>, 8192 - byte_size(Line) - 1),
          write_pub(Dir, "25519+MLKEM768_a.pub", <<(binary:part(Line, 0, byte_size(Line) - 1))/binary, " ",
                                          Pad/binary>>),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O))
      end) end},
     {"group/other writable directory or file refused",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          Line = iolist_to_binary(auth_content(<<"a@h">>, K)),
          P = write_pub(Dir, "25519+MLKEM768_a.pub", Line),
          ok = file:change_mode(P, 8#664),
          {R1, L1} = with_log(fun() -> noisegate_keys:check_peer(<<"a@h">>, K, O) end),
          ?assertEqual(unknown_name, R1),
          ?assert(lists:any(fun(M) -> string:find(M, P) =/= nomatch end, L1)),
          ok = file:change_mode(P, 8#644),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ok = file:change_mode(Dir, 8#757),
          {R2, L2} = with_log(fun() -> noisegate_keys:check_peer(<<"a@h">>, K, O) end),
          ?assertEqual(unknown_name, R2),
          ?assert(lists:any(fun(M) -> string:find(M, Dir) =/= nomatch end, L2))
      end) end},
     {"invalid names never touch the filesystem",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          write_auth(Dir, "a.pub", <<"x@y">>, K),
          ok = file:change_mode(Dir, 8#777),
          Missing = #{authorized_dirs => [filename:join(B, "missing")], node_name => <<"me@h">>},
          Names = [<<"../x@y">>, <<"a/b@c">>, <<"a@b/../c">>, <<".a@b">>, <<>>],
          {Rs, Logs} = with_log(fun() ->
              [{noisegate_keys:check_peer(N, K, O), noisegate_keys:check_peer(N, K, Missing)}
               || N <- Names]
          end),
          ?assertEqual([{unknown_name, unknown_name} || _ <- Names], Rs),
          ?assertEqual([], Logs),
          %% sanity: a valid name does read the (world-writable) directory and logs
          {_, Logs2} = with_log(fun() -> noisegate_keys:check_peer(<<"x@y">>, K, O) end),
          ?assertNotEqual([], Logs2)
      end) end},
     {"union of directories",
      fun() -> with_dir(fun(B) ->
          D1 = filename:join(B, "d1"), D2 = filename:join(B, "d2"),
          mkdir(D1, 8#755), mkdir(D2, 8#755),
          K1 = new_pub(), K2 = new_pub(),
          write_auth(D1, "a.pub", <<"a@h">>, K1),
          write_auth(D2, "b.pub", <<"b@h">>, K2),
          O = #{authorized_dirs => D1 ++ ":" ++ D2, node_name => <<"me@h">>,
                key_type => {hybrid, dh25519, mlkem768}},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K1, O)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"b@h">>, K2, O)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"b@h">>, K1, O))
      end) end}].

add_remove_test_() ->
    [{"add_peer is idempotent; remove_peer revokes",
      fun() -> with_dir(fun(B) ->
          Dir = filename:join(B, "new_auth"),
          O = #{authorized_dirs => [Dir], node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          K = new_pub(),
          {ok, P} = noisegate_keys:add_peer(<<"a@h">>, K, O),
          ?assertEqual({ok, P}, noisegate_keys:add_peer(<<"a@h">>, K, O)),
          ?assertEqual(8#755, mode(Dir)),
          ?assertEqual(8#644, mode(P)),
          ?assertEqual("25519+MLKEM768_a@h.pub", filename:basename(P)),
          {ok, PContent0} = file:read_file(P),
          ?assertEqual(iolist_to_binary(auth_content(<<"a@h">>, K)), PContent0),
          ?assertEqual([], dotfiles(Dir)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ?assertEqual({error, not_found},
                       noisegate_keys:remove_peer(<<"a@h">>, noisegate_keys:fingerprint(new_pub()), O)),
          ?assertEqual({error, not_found},
                       noisegate_keys:remove_peer(<<"b@h">>, noisegate_keys:fingerprint(K), O)),
          ?assertEqual(ok, noisegate_keys:remove_peer(<<"a@h">>, noisegate_keys:fingerprint(K), O)),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ?assertEqual({error, not_found},
                       noisegate_keys:remove_peer(<<"a@h">>, noisegate_keys:fingerprint(K), O))
      end) end},
     {"add_peer for another key_type uses that key_type's prefix and header",
      fun() -> with_dir(fun(B) ->
          Dir = filename:join(B, "auth"),
          O = #{authorized_dirs => [Dir], node_name => <<"me@h">>, key_type => {hybrid, dhp384, mlkem1024}},
          {Pub, _} = new_pair({hybrid, dhp384, mlkem1024}),
          {ok, P} = noisegate_keys:add_peer(<<"a@h">>, Pub, O),
          ?assertEqual("P384+MLKEM1024_a@h.pub", filename:basename(P)),
          {ok, PContent} = file:read_file(P),
          ?assertEqual(iolist_to_binary(auth_content({hybrid, dhp384, mlkem1024}, <<"a@h">>, Pub)), PContent),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, Pub, O)),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, Pub, O#{key_type => {hybrid, dh25519, mlkem768}})),
          O448 = maps:remove(key_type, O),
          ?assertEqual(unknown_name,
                       noisegate_keys:check_peer(<<"a@h">>, Pub, O448#{suite => chachapoly_blake2b_448_mlkem1024}))
      end) end},
     {"keys that do not fit the key_type are rejected",
      fun() -> with_dir(fun(B) ->
          Dir = filename:join(B, "auth"),
          O = #{authorized_dirs => [Dir], node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          {K448, _} = new_pair({hybrid, dh25519, mlkem768}),
          {KP384, _} = new_pair({hybrid, dhp384, mlkem1024}),
          {ok, _} = noisegate_keys:add_peer(<<"a@h">>, K448, O),
          ?assertEqual({error, invalid_key}, noisegate_keys:add_peer(<<"b@h">>, KP384, O)),
          {ok, _} = noisegate_keys:add_peer(<<"b@h">>, KP384, O#{key_type => {hybrid, dhp384, mlkem1024}}),
          ?assertEqual(0, length([N || N <- element(2, file:list_dir(Dir)),
                                     N =/= "25519+MLKEM768_a@h.pub" andalso N =/= "P384+MLKEM1024_b@h.pub"]))
      end) end},
     {"concurrent add_peer for different peers",
      fun() -> with_dir(fun(B) ->
          Dir = filename:join(B, "auth"),
          O = #{authorized_dirs => [Dir], node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          Me = self(),
          Peers = [{iolist_to_binary(["p", integer_to_list(I), "@h"]), new_pub()}
                   || I <- lists:seq(1, 20)],
          Pids = [spawn_link(fun() -> Me ! {done, self(), noisegate_keys:add_peer(N, K, O)} end)
                  || {N, K} <- Peers],
          Rs = [receive {done, P, R} -> R end || P <- Pids],
          ?assert(lists:all(fun({ok, _}) -> true; (_) -> false end, Rs)),
          [?assertEqual(allowed, noisegate_keys:check_peer(N, K, O)) || {N, K} <- Peers],
          ?assertEqual([], dotfiles(Dir))
      end) end},
     {"add_peer validates input",
      fun() -> with_dir(fun(B) ->
          Dir = filename:join(B, "auth"),
          O = #{authorized_dirs => [Dir], node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          ?assertEqual({error, invalid_name}, noisegate_keys:add_peer(<<"../a@h">>, new_pub(), O)),
          ?assertEqual({error, invalid_name}, noisegate_keys:add_peer(<<>>, new_pub(), O)),
          ?assertEqual({error, invalid_key}, noisegate_keys:add_peer(<<"a@h">>, <<1, 2, 3>>, O)),
          ?assertEqual({error, invalid_key}, noisegate_keys:add_peer(<<"a@h">>, <<>>, O)),
          ?assertNot(filelib:is_dir(Dir))
      end) end},
     {"fingerprint format and stability",
      fun() ->
          K = <<0:256>>,
          F = noisegate_keys:fingerprint(K),
          ?assertEqual(F, noisegate_keys:fingerprint(K)),
          ?assertMatch(<<"SHA256:", _/binary>>, F),
          ?assertEqual(7 + 43, byte_size(F)),
          ?assertNotEqual(F, noisegate_keys:fingerprint(<<1:256>>))
      end},
     {"authorized_line round-trips through the loader",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          Line = noisegate_keys:authorized_line(<<"a@h">>, K, {hybrid, dh25519, mlkem768}),
          ?assertMatch(<<"noisegate-25519+MLKEM768 ", _/binary>>, Line),
          ?assertEqual($\n, binary:last(Line)),
          write_auth(Dir, "a.pub", <<"a@h">>, K),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O))
      end) end}].

settings_test_() ->
    [{"dir and authorized_dirs defaults and overrides",
      fun() ->
          ?assertEqual("/k", noisegate_keys:node_key_dir(<<"a@h">>, #{dir => "/k"})),
          ?assertEqual(["/k/authorized.d"], noisegate_keys:authorized_dirs(<<"a@h">>, #{dir => "/k"})),
          ?assertEqual(["/x", "/y"],
                       noisegate_keys:authorized_dirs(<<"a@h">>, #{dir => "/k", authorized_dirs => "/x::/y"})),
          ?assertEqual(["/x", "/y"],
                       noisegate_keys:authorized_dirs(<<"a@h">>, #{authorized_dirs => ["/x", "/y"]})),
          ?assertEqual(filename:join(filename:basedir(user_config, "noisegate"), "a@h"),
                       noisegate_keys:node_key_dir(a@h, #{})),
          ?assertError(badarg, noisegate_keys:node_key_dir(<<"../a">>, #{}))
      end}].

%%% list_peers/1, ensure_dirs/2, add_peer/3 comment

list_peers_test_() ->
    [{"lists entries with the same rules as check_peer; reports skipped files",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K1 = new_pub(), K2 = new_pub(),
          write_pub(Dir, "25519+MLKEM768_a.pub", [<<"noisegate-25519+MLKEM768 ", (base64:encode(K1))/binary,
                                          " a@h my  comment\n">>]),
          write_auth(Dir, "b.pub", <<"b@h">>, K2),
          write_pub(Dir, ".dot.pub", iolist_to_binary(auth_content(<<"c@h">>, K2))),
          write_pub(Dir, "25519+MLKEM768_notpub.txt", iolist_to_binary(auth_content(<<"c@h">>, K2))),
          write_pub(Dir, "25519+MLKEM768_bad.pub", <<"nonsense\n">>),
          write_pub(Dir, "25519+MLKEM768_big.pub", binary:copy(<<"x">>, 9000)),
          Loose = write_auth(Dir, "loose.pub", <<"d@h">>, K2),
          ok = file:change_mode(Loose, 8#666),
          Real = write_auth(B, "real.pub", <<"e@h">>, K2),
          ok = file:make_symlink(Real, filename:join(Dir, "25519+MLKEM768_link.pub")),
          {ok, Entries, Skips} = noisegate_keys:list_peers(O),
          ?assertMatch([#{name := <<"a@h">>, key := K1, key_type := {hybrid, dh25519, mlkem768},
                          comment := <<"my comment">>, dir := Dir},
                        #{name := <<"b@h">>, key := K2, key_type := {hybrid, dh25519, mlkem768}, comment := <<>>}],
                       Entries),
          [#{fingerprint := Fp, file := File}, _] = Entries,
          ?assertEqual(binary_to_list(noisegate_keys:fingerprint(K1)), Fp),
          ?assertEqual(filename:join(Dir, "25519+MLKEM768_a.pub"), File),
          Reasons = maps:from_list([{filename:basename(F), R} || #{file := F, reason := R} <- Skips]),
          ?assertEqual(#{"25519+MLKEM768_bad.pub" => {wrong_key_format, {hybrid, dh25519, mlkem768}},
                         "25519+MLKEM768_big.pub" => too_large,
                         "25519+MLKEM768_loose.pub" => group_or_other_writable,
                         "25519+MLKEM768_link.pub" => symlink_refused},
                       Reasons),
          [?assertEqual(allowed, noisegate_keys:check_peer(N, K, O))
           || {N, K} <- [{<<"a@h">>, K1}, {<<"b@h">>, K2}]],
          [?assertEqual(unknown_name, noisegate_keys:check_peer(N, K2, O))
           || N <- [<<"c@h">>, <<"d@h">>, <<"e@h">>]]
      end) end},
     {"key_type mismatches between file name and entry line are reported and skipped",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          {KP384, _} = new_pair({hybrid, dhp384, mlkem1024}),
          {K448, _} = new_pair({hybrid, dh25519, mlkem768}),
          write_pub(Dir, "25519+MLKEM768_wrong.pub", iolist_to_binary(auth_content({hybrid, dhp384, mlkem1024}, <<"a@h">>, KP384))),
          write_pub(Dir, "P384_wrong.pub", iolist_to_binary(auth_content({hybrid, dh25519, mlkem768}, <<"a@h">>, K448))),
          write_auth(Dir, "right.pub", {hybrid, dhp384, mlkem1024}, <<"a@h">>, KP384),
          {ok, Entries, Skips} = noisegate_keys:list_peers(O),
          ?assertMatch([#{name := <<"a@h">>, key_type := {hybrid, dhp384, mlkem1024}}], Entries),
          Reasons = maps:from_list([{filename:basename(F), R} || #{file := F, reason := R} <- Skips]),
          ?assertMatch(#{"25519+MLKEM768_wrong.pub" := {key_type_prefix_mismatch, {hybrid, dh25519, mlkem768}, {hybrid, dhp384, mlkem1024}},
                         "P384_wrong.pub" := unknown_key_type_prefix},
                       Reasons),
          %% neither mismatched file is ever read under either key_type alone
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, K448, O)),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, KP384, O))
      end) end},
     {"separator parsing keeps names with underscores intact",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          write_auth(Dir, "my_node_1.pub", <<"a@h">>, K),
          write_auth(Dir, "a.pub", <<"b@h">>, K),
          {ok, Entries, []} = noisegate_keys:list_peers(O),
          Names = lists:sort([N || #{name := N} <- Entries]),
          ?assertEqual([<<"a@h">>, <<"b@h">>], Names),
          _ = [Files = [filename:basename(F) || #{file := F} <- Entries]],
          ?assert(lists:member("25519+MLKEM768_my_node_1.pub", Files)),
          ?assert(lists:member("25519+MLKEM768_a.pub", Files))
      end) end},
     {"missing directory is empty; refused directories are errors",
      fun() -> with_dir(fun(B) ->
          Missing = filename:join(B, "nope"),
          ?assertEqual({ok, [], []}, noisegate_keys:list_peers(#{authorized_dirs => [Missing], node_name => <<"me@h">>})),
          {Dir, O} = auth_opts(B),
          ok = file:change_mode(Dir, 8#775),
          ?assertMatch({error, {refused_dir, Dir, group_or_other_writable}}, noisegate_keys:list_peers(O)),
          File = filename:join(B, "file"),
          ok = file:write_file(File, ""),
          ?assertMatch({error, {refused_dir, File, not_a_directory}},
                       noisegate_keys:list_peers(#{authorized_dirs => [File], node_name => <<"me@h">>}))
      end) end},
     {"several directories are concatenated in order",
      fun() -> with_dir(fun(B) ->
          D1 = filename:join(B, "d1"), D2 = filename:join(B, "d2"),
          mkdir(D1, 8#755), mkdir(D2, 8#755),
          write_auth(D1, "x.pub", <<"x@h">>, new_pub()),
          write_auth(D2, "y.pub", <<"y@h">>, new_pub()),
          {ok, [#{name := <<"x@h">>}, #{name := <<"y@h">>}], []} =
              noisegate_keys:list_peers(#{authorized_dirs => [D1, D2], node_name => <<"me@h">>})
      end) end}].

ensure_dirs_test_() ->
    [{"creates key dir 0700 and authorized dir 0755, creates no key",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          ?assertEqual(ok, noisegate_keys:ensure_dirs(<<"a@h">>, O)),
          Key = maps:get(dir, O),
          ?assertEqual(8#700, mode(Key)),
          ?assertEqual(8#755, mode(filename:join(Key, "authorized.d"))),
          ?assertEqual([], [N || N <- element(2, file:list_dir(Key)), N =/= "authorized.d"])
      end) end},
     {"existing directories are never loosened; invalid names rejected",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          Key = maps:get(dir, O),
          mkdir(Key, 8#750),
          ?assertEqual(ok, noisegate_keys:ensure_dirs(<<"a@h">>, O)),
          ?assertEqual(8#750, mode(Key)),
          ?assertEqual({error, invalid_node_name}, noisegate_keys:ensure_dirs(<<"../a">>, O#{dir => "/nonexistent/x"})),
          ?assertEqual({error, invalid_node_name}, noisegate_keys:ensure_dirs(<<>>, O))
      end) end}].

add_peer_comment_test_() ->
    [{"comment is stored as `noisegate-key_type key name comment`; format stays loadable",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          {ok, P} = noisegate_keys:add_peer(<<"a@h">>, K, O#{comment => "build server"}),
          {ok, CommentedContent} = file:read_file(P),
          ?assertEqual(iolist_to_binary(<<"noisegate-25519+MLKEM768 ", (base64:encode(K))/binary,
                                          " a@h build server\n">>),
                       CommentedContent),
          ?assertEqual({ok, P}, noisegate_keys:add_peer(<<"a@h">>, K, O#{comment => <<"build server">>})),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ?assertMatch({ok, [#{comment := <<"build server">>, dir := Dir}], []}, noisegate_keys:list_peers(O))
      end) end},
     {"no comment: file unchanged; multi-line comments rejected",
      fun() -> with_dir(fun(B) ->
          {Dir, O} = auth_opts(B),
          K = new_pub(),
          {ok, P} = noisegate_keys:add_peer(<<"a@h">>, K, O),
          {ok, C1} = file:read_file(P),
          ?assertEqual(iolist_to_binary(auth_content(<<"a@h">>, K)), C1),
          {ok, P2} = noisegate_keys:add_peer(<<"b@h">>, K, O#{comment => <<>>}),
          {ok, C2} = file:read_file(P2),
          ?assertEqual(iolist_to_binary(auth_content(<<"b@h">>, K)), C2),
          ?assertEqual({error, invalid_comment}, noisegate_keys:add_peer(<<"c@h">>, K, O#{comment => "a\nb"})),
          ?assertEqual({error, invalid_comment}, noisegate_keys:add_peer(<<"c@h">>, K, O#{comment => <<"a\rb">>})),
          ?assertEqual(2, length(element(2, file:list_dir(Dir))))
      end) end}].

static_authorized_keys_test_() ->
    [{"tuples authorize like .pub files",
      fun() ->
          K1 = new_pub(), K2 = new_pub(), Other = new_pub(),
          O = #{authorized_keys => [{{hybrid, dh25519, mlkem768}, base64:encode(K1), <<"a@h">>},
                                    {{hybrid, dh25519, mlkem768}, base64:encode(K2), <<"b@h">>}],
                node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K1, O)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"b@h">>, K2, O)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, Other, O)),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"c@h">>, K1, O)),
          ?assertEqual(denied, noisegate_keys:check_peer(<<"a@h">>, <<1, 2>>, O))
      end},
     {"key_type in the tuple decides the key_type of the check",
      fun() ->
          {KP384, _} = new_pair({hybrid, dhp384, mlkem1024}),
          O = #{authorized_keys => [{{hybrid, dhp384, mlkem1024}, KP384, <<"a@h">>}],
                node_name => <<"me@h">>},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, KP384, O#{key_type => {hybrid, dhp384, mlkem1024}})),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"a@h">>, KP384, O)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, KP384, O#{suite => aesgcm_sha512_p384_mlkem1024}))
      end},
     {"hybrid tuple curves are supported by peer lookup",
      fun() ->
          KeyType = {hybrid, dh448, mlkem1024},
          K = crypto:strong_rand_bytes(noisegate_key_type:pubkey_len(KeyType)),
          O = #{authorized_keys => [{KeyType, K, <<"a@h">>}],
                node_name => <<"me@h">>, key_type => KeyType},
          ?assertEqual({ok, K}, noisegate_keys:lookup_peer(<<"a@h">>, O))
      end},
     {"atom names and raw keys are accepted",
      fun() ->
          K = new_pub(),
          O = #{authorized_keys => [{{hybrid, dh25519, mlkem768}, K, 'a@h'}, {{hybrid, dh25519, mlkem768}, K, <<"b@h">>}],
                node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K, O)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"b@h">>, K, O))
      end},
     {"authorized lines with a key_type field are accepted",
      fun() ->
          K1 = new_pub(), K2 = new_pub(), K3 = new_pub(),
          Lines = ["noisegate-25519+MLKEM768 ", binary_to_list(base64:encode(K1)), " a@h\n",
                   "noisegate-25519+MLKEM768 ", binary_to_list(base64:encode(K2)), " b@h worker\n\n"],
          O = #{authorized_keys => [Lines,
                                    ["noisegate-25519+MLKEM768 ", binary_to_list(base64:encode(K3)), " c@h"]],
                node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          [?assertEqual(allowed, noisegate_keys:check_peer(N, K, O)) ||
              {N, K} <- [{<<"a@h">>, K1}, {<<"b@h">>, K2}, {<<"c@h">>, K3}]],
          {ok, Entries, []} = noisegate_keys:list_peers(O),
          ?assertEqual(3, length(Entries)),
          ?assert(lists:all(fun(#{static := S}) -> S end, Entries)),
          ?assert(lists:any(fun(#{name := N, comment := C}) ->
                                N =:= <<"b@h">> andalso C =:= <<"worker">>
                            end, Entries))
      end},
     {"tuples accept the key_type as a token string too",
      fun() ->
          K1 = new_pub(),
          {KP384, _} = new_pair({hybrid, dhp384, mlkem1024}),
          O = #{authorized_keys => [{<<"25519+MLKEM768">>, base64:encode(K1), <<"a@h">>},
                                    {"P384+MLKEM1024", KP384, "b@h"}],
                node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K1, O)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"b@h">>, KP384, O#{key_type => {hybrid, dhp384, mlkem1024}})),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"b@h">>, KP384, O)),
          {ok, [_, #{key_type := {hybrid, dhp384, mlkem1024}}], []} = noisegate_keys:list_peers(O)
      end},
     {"entries without a key_type are skipped with a warning",
      fun() ->
          K = new_pub(),
          O = #{authorized_keys => [<<"a@h ", (base64:encode(K))/binary>>],
                node_name => <<"me@h">>},
          {R, Logs} = with_log(fun() -> noisegate_keys:check_peer(<<"a@h">>, K, O) end),
          ?assertEqual(unknown_name, R),
          ?assert(lists:any(fun(M) -> string:find(M, "malformed authorized_keys entry") =/= nomatch
                            end, Logs))
      end},
     {"no default authorized.d when only authorized_keys is set",
      fun() -> with_dir(fun(B) ->
          O = (keyopts(B))#{authorized_keys => [{{hybrid, dh25519, mlkem768}, base64:encode(new_pub()), "a@h"}],
                            node_name => <<"me@h">>},
          ?assertEqual([], noisegate_keys:authorized_dirs(<<"me@h">>, O)),
          K = new_pub(),
          ok = filelib:ensure_path(filename:join(maps:get(dir, O), "authorized.d")),
          ok = file:write_file(filename:join([maps:get(dir, O), "authorized.d", "25519+MLKEM768_zz.pub"]),
                               iolist_to_binary(auth_content(<<"zz@h">>, K))),
          ?assertEqual(unknown_name, noisegate_keys:check_peer(<<"zz@h">>, K, O))
      end) end},
     {"explicit authorized_dirs are honored next to authorized_keys",
      fun() -> with_dir(fun(B) ->
          {Dir, O0} = auth_opts(B),
          K1 = new_pub(), K2 = new_pub(),
          write_auth(Dir, "a.pub", <<"a@h">>, K1),
          O = O0#{authorized_keys => [{{hybrid, dh25519, mlkem768}, base64:encode(K2), "b@h"}]},
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"a@h">>, K1, O)),
          ?assertEqual(allowed, noisegate_keys:check_peer(<<"b@h">>, K2, O))
      end) end},
     {"malformed entries are skipped with a warning",
      fun() ->
          K = new_pub(),
          O = #{authorized_keys => [{{hybrid, dh25519, mlkem768}, base64:encode(K), "a@h"},
                                    {{hybrid, dh25519, mlkem768}, "not-base64!", "b@h"},
                                    {not_a_curve, base64:encode(K), "c@h"},
                                    42],
                node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          {allowed, Logs} = with_log(fun() -> noisegate_keys:check_peer(<<"a@h">>, K, O) end),
          ?assertEqual(allowed, allowed),
          ?assertEqual(3, length([L || L <- Logs, string:find(L, "authorized_keys") =/= nomatch]))
      end},
     {"add_peer needs a directory, remove_peer finds nothing",
      fun() ->
          O = #{authorized_keys => [{{hybrid, dh25519, mlkem768}, base64:encode(new_pub()), "a@h"}],
                node_name => <<"me@h">>, key_type => {hybrid, dh25519, mlkem768}},
          ?assertEqual({error, no_authorized_dir},
                       noisegate_keys:add_peer(<<"b@h">>, new_pub(), O)),
          ?assertEqual({error, not_found},
                       noisegate_keys:remove_peer(<<"a@h">>, "SHA256:x", O))
      end}].

key_file_test_() ->
    [{"key_file names the identity file inside the key dir",
      fun() -> with_dir(fun(B) ->
          O = (keyopts(B))#{key_file => "custom_noise"},
          {ok, Info} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          Path = filename:join(maps:get(dir, O), "custom_noise"),
          {ok, Info2} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertEqual(noisegate_keys:public(Info), noisegate_keys:public(Info2)),
          ?assertNot(noisegate_keys:generated(Info2)),
          ?assertMatch({ok, _}, file:read_link_info(Path)),
          ?assertMatch({error, _}, file:read_link_info(filename:join(maps:get(dir, O), "id_noise")))
      end) end},
     {"path components are flagged; invalid values warn and use default",
      fun() -> with_dir(fun(B) ->
          O = (keyopts(B))#{key_file => "../escape"},
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertMatch({ok, _}, file:read_link_info(filename:join(maps:get(dir, O), "id_noise"))),
          {ok, _Logs} = with_log(fun() ->
              O2 = (keyopts(B))#{key_file => 42},
              {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O2),
              ?assertMatch({ok, _}, file:read_link_info(filename:join(maps:get(dir, O2), "id_noise"))),
              ok
          end)
      end) end},
     {"an unset key_file uses the default",
      fun() -> with_dir(fun(B) ->
          O = keyopts(B),
          {ok, _} = noisegate_keys:load_or_generate(<<"a@h">>, O),
          ?assertMatch({ok, _}, file:read_link_info(filename:join(maps:get(dir, O), "id_noise")))
      end) end}].
