%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Key management and peer authorization for the noisegate distribution carrier.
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

-module(noisegate_keys).

%% This module is called while the VM is still booting (from `listen/2`), so it is
%% made of pure functions and file I/O only: no processes, no ETS, no application
%% environment. All settings come in through the `Opts` map, which the config
%% loader builds from the optfile and built-in defaults.
%% 
%% Node names and keys received from the network are untrusted: they are never
%% used to build file paths. Authorization is done by parsing the contents of the
%% `*.pub` files in the authorized directories.
%% 
%% Secret key material is never logged and never part of an error term.

-include_lib("kernel/include/file.hrl").

-export([
    node_key_dir/2,
    authorized_dirs/2,
    load_or_generate/2,
    check_authorized_curves/2,
    print_public/0,
    fingerprint/1,
    authorized_line/3,
    check_peer/3,
    lookup_peer/2,
    add_peer/3,
    remove_peer/3,
    list_peers/1,
    ensure_dirs/2,
    valid_node_name/1
]).

-export([public/1, secret/1, generated/1, curve/1]).

-export_type([opts/0, node_name/0, key_info/0, peer_entry/0, skipped/0]).

-define(KEY_FILE, "id_noise").
-define(AUTHORIZED_SUBDIR, "authorized.d").
-define(STATIC_FILE, "(authorized_keys)").
-define(MAX_PUB_FILE, 8192).
-define(MAX_KEY_FILE, 8192).
-define(MAX_NAME, 255).

-type node_name() :: atom() | binary() | string().
%% An authorized key entry: a `{Curve, Key, Name}` tuple with the curve as a
%% token (`"25519"`, `"P384"`, ...) or as a curve atom (`dh25519`, ...), and a
%% base64 (or raw) key -- or an entry line
%% "noisegate-<curve> <base64key> <name> [comment]"
%% as a string or binary. Comments belong in the config file as `%` lines,
%% not in the tuples.
-type authorized_key() :: {noisegate_curves:curve() | string() | binary(),
                           string() | binary(), node_name()} |
                          string() | binary().
-type opts() :: #{dir             => file:filename(),
                  key_file        => file:filename() | string() | binary() | atom(),
                  generate        => boolean(),
                  authorized_dirs => [file:filename()] | string(),
                  authorized_keys => [authorized_key()] | authorized_key(),
                  keygen          => fun(() -> {binary(), binary()}),
                  suite           => noisegate_protocol:suite(),
                  curve           => noisegate_curves:curve(),
                  node_name       => node_name(),
                  comment         => binary() | string()}.
-type peer_entry() :: #{name        := binary(),
                        key         := binary(),
                        curve       := noisegate_curves:curve(),
                        fingerprint := string(),
                        comment     := binary(),
                        file        := file:filename(),
                        dir         := file:filename(),
                        static      => boolean()}.
-type skipped() :: #{file   := file:filename(),
                     reason := term()}.
%% The secret is only reachable through secret/1, so that printing or logging
%% a key_info() cannot leak it.
-opaque key_info() :: #{public      := binary(),
                        secret      := fun(() -> binary()),
                        curve       := noisegate_curves:curve(),
                        fingerprint := binary(),
                        generated   := boolean()}.

%%
%% Settings
%%

%% Directory holding the identity key of `NodeName`.
%% 
%% Uses the `dir` setting when present, otherwise
%% `filename:basedir(user_config, "noisegate")/NodeName`. Raises `badarg` when a
%% default path is needed and `NodeName` is not a valid node name.
-spec node_key_dir(node_name(), opts()) -> file:filename().
node_key_dir(NodeName, Opts) ->
    case setting(dir, Opts) of
        {ok, Dir} ->
            to_list(Dir);
        error ->
            case name_to_binary(NodeName) of
                {ok, Bin} ->
                    case valid_node_name(Bin) of
                        true ->
                            filename:join(filename:basedir(user_config, "noisegate"),
                                          binary_to_list(Bin));
                        false ->
                            erlang:error(badarg)
                    end;
                error ->
                    erlang:error(badarg)
            end
    end.

%% Authorized directories: the `authorized_dirs` setting (a list, or a
%% colon-separated string), defaulting to `<keydir>/authorized.d`. When
%% `authorized_keys` is set and no directories are configured, the static keys
%% from the config replace the default directory.
-spec authorized_dirs(node_name(), opts()) -> [file:filename()].
authorized_dirs(NodeName, Opts) ->
    case setting(authorized_dirs, Opts) of
        {ok, [H | _] = Str} when is_integer(H) ->
            split_dirs(Str);
        {ok, List} when is_list(List) ->
            [to_list(D) || D <- List, D =/= "", D =/= <<>>];
        {ok, Bin} when is_binary(Bin) ->
            split_dirs(binary_to_list(Bin));
        _ ->
            case setting(authorized_keys, Opts) of
                {ok, _} ->
                    [];
                error ->
                    [filename:join(node_key_dir(NodeName, Opts), ?AUTHORIZED_SUBDIR)]
            end
    end.

split_dirs(Str) ->
    [D || D <- string:split(Str, ":", all), D =/= ""].

%% The name of the identity key file inside the key directory: the `key_file`
%% setting, defaulting to `id_noise`. The file name carries no meaning: the
%% curve is stored inside the file. Only the base name is used, so the key
%% stays inside the key directory.
-spec key_file_name(opts()) -> file:filename().
key_file_name(Opts) ->
    case setting(key_file, Opts) of
        {ok, Value} ->
            validate_key_file(Value);
        error ->
            ?KEY_FILE
    end.

validate_key_file(B) when is_binary(B) ->
    validate_key_file(binary_to_list(B));
validate_key_file(A) when is_atom(A) ->
    validate_key_file(atom_to_list(A));
validate_key_file(L) when is_list(L) ->
    case L of
        "" -> invalid_key_file(L);
        "." -> invalid_key_file(L);
        ".." -> invalid_key_file(L);
        _ ->
            case L =:= filename:basename(L) of
                true -> L;
                false -> invalid_key_file(L)
            end
    end;
validate_key_file(Other) ->
    invalid_key_file(Other).

invalid_key_file(Value) ->
    logger:warning(
        "noisegate_keys: invalid value for key_file: ~0p, using ~ts",
        [Value, ?KEY_FILE]),
    ?KEY_FILE.

generate_enabled(Opts) ->
    case setting(generate, Opts) of
        {ok, B} when is_boolean(B) ->
            B;
        {ok, "true"} ->
            true;
        {ok, "false"} ->
            false;
        {ok, Other} ->
            logger:warning("noisegate_keys: invalid value for generate: ~p, using true", [Other]),
            true;
        error ->
            true
    end.

setting(Key, Opts) ->
    maps:find(Key, Opts).

%% The local node name, needed for default directories by functions that
%% have no NodeName argument. TODO: confirm how check_peer/3, add_peer/3 and
%% remove_peer/3 should learn the local node name; for now: Opts `node_name`,
%% then node().
local_name(Opts) ->
    case maps:find(node_name, Opts) of
        {ok, N} ->
            N;
        error ->
            local_node_name()
    end.

local_node_name() ->
    case node() of
        nonode@nohost ->
            erlang:error(distribution_not_started);
        Node ->
            atom_to_list(Node)
    end.

dirs_for(Opts) ->
    try
        authorized_dirs(local_name(Opts), Opts)
    catch
        error:badarg ->
            logger:warning("noisegate_keys: cannot determine authorized directories"),
            []
    end.

%%
%% Identity key
%%

%% Loads the identity key of `NodeName`, generating and persisting it when
%% missing (unless generation is disabled). The curve comes from the `curve`
%% or `suite` setting (the suite's curve), defaulting to `448'
%% (`noisegate_curves:default()', the curve of the default suite). A key file
%% whose curve differs from that curve is rejected with an error naming both
%% curves.
%%
%% Concurrent starters end up with the same key: the key file is published with
%% `file:make_link/2`, and the loser of the race reads the winner's key.
-spec load_or_generate(node_name(), opts()) -> {ok, key_info()} | {error, term()}.
load_or_generate(NodeName, Opts) ->
    case name_to_binary(NodeName) of
        {ok, Bin} ->
            case valid_node_name(Bin) of
                true ->
                    load_or_generate_1(Bin, Opts);
                false ->
                    {error, invalid_node_name}
            end;
        error ->
            {error, invalid_node_name}
    end.

load_or_generate_1(Name, Opts) ->
    Curve = opts_curve(Opts),
    Dir = node_key_dir(Name, Opts),
    Path = filename:join(Dir, key_file_name(Opts)),
    case read_key(Path) of
        {ok, KeyCurve, Secret} ->
            case KeyCurve =:= Curve of
                true ->
                    {ok, key_info(KeyCurve, Secret, false)};
                false ->
                    {error, {curve_mismatch, Path, KeyCurve, Curve}}
            end;
        {error, _} = Error ->
            Error;
        missing ->
            case generate_enabled(Opts) of
                true ->
                    generate(Name, Dir, Path, Curve, Opts);
                false ->
                    {error, {no_key, Path}}
            end
    end.

%% The curve of this load: the `curve` setting, else the curve of the `suite`
%% setting, else the default curve (the curve of the default suite).
opts_curve(Opts) ->
    case maps:find(curve, Opts) of
        {ok, Curve} ->
            Curve;
        error ->
            case maps:find(suite, Opts) of
                {ok, Suite} ->
                    noisegate_protocol:suite_curve(Suite);
                error ->
                    noisegate_curves:default()
            end
    end.

generate(Name, Dir, Path, Curve, Opts) ->
    case mkdir_p(Dir, 8#700) of
        ok ->
            case run_keygen(maps:get(keygen, Opts, undefined), Curve) of
                {ok, Secret} ->
                    publish_key(Name, Dir, Path, Curve, Secret);
                {error, _} = Error ->
                    Error
            end;
        {error, Reason} ->
            {error, {mkdir_failed, Reason, Dir}}
    end.

publish_key(Name, Dir, Path, Curve, Secret) ->
    case publish(Dir, Path, 8#600, [key_file_content(Curve, Secret)]) of
        ok ->
            Info = key_info(Curve, Secret, true),
            Pub = public(Info),
            Fp = fingerprint(Info),
            PubPath = publish_own_pub(Name, Dir, Curve, Pub),
            logger:notice("noisegate_keys: generated new identity key ~ts~n"
                          "Add this line to the authorized directory of other nodes,~n"
                          "or copy ~ts:~n~ts"
                          "Fingerprint: ~ts",
                          [Path, PubPath, authorized_line(Name, Pub, Curve), Fp]),
            {ok, Info};
        {error, eexist} ->
            case read_key(Path) of
{ok, KeyCurve, Winner} ->
    case KeyCurve =:= Curve of
        true -> {ok, key_info(KeyCurve, Winner, false)};
        false -> {error, {curve_mismatch, Path, KeyCurve, Curve}}
    end;
                missing ->
                    {error, {no_key, Path}};
                {error, _} = Error ->
                    Error
            end;
        {error, Reason} ->
            {error, {write_failed, Reason, Path}}
    end.

%% Convenience copy of this node's own authorized line, written next to the
%% identity key as `<Curve>_<Name>.pub' (mode 0644). It can be copied verbatim
%% into an authorized directory, or its one-line content passed around as
%% text. It is informational only: it is never read back, the identity key
%% file stays the single source of truth, and a stale copy is replaced when
%% the key is regenerated. A failure to write it is logged, never fatal.
publish_own_pub(Name, Dir, Curve, Pub) ->
    Path = filename:join(Dir, noisegate_curves:authorized_file_name(Curve, Name)),
    Line = authorized_line(Name, Pub, Curve),
    case publish(Dir, Path, 8#644, [Line]) of
        ok ->
            ok;
        {error, eexist} ->
            own_pub_exists(Path, Line, Dir);
        {error, Reason} ->
            logger:warning("noisegate_keys: could not write ~ts: ~p", [Path, Reason])
    end,
    Path.

%% The path exists. Inspect it with `read_link_info' (lstat), which does not
%% follow symlinks. A symlink is never followed and never written through:
%% `file:delete' removes the link itself, leaving its target untouched, and a
%% fresh regular file is published in its place. The same link-then-replace
%% dance serves stale regular copies, so nothing is ever written through
%% `Path' and a swap between the check and the write can only fail with
%% eexist, never redirect a write outside the key directory.
own_pub_exists(Path, Line, Dir) ->
    case file:read_link_info(Path) of
        {ok, #file_info{type = regular}} ->
            case file:read_file(Path) of
                {ok, Line} ->
                    ok;
                _ ->
                    relink_own_pub(Path, Line, Dir)
            end;
        {ok, #file_info{type = symlink}} ->
            logger:warning("noisegate_keys: ~ts is a symlink, replacing it "
                           "with a regular file", [Path]),
            relink_own_pub(Path, Line, Dir);
        {ok, #file_info{type = Other}} ->
            logger:warning("noisegate_keys: refusing to write ~ts: not a "
                           "regular file but ~0p", [Path, Other]);
        {error, Reason} ->
            logger:warning("noisegate_keys: could not inspect ~ts: ~p", [Path, Reason])
    end.

relink_own_pub(Path, Line, Dir) ->
    case file:delete(Path) of
        ok ->
            case publish(Dir, Path, 8#644, [Line]) of
                ok ->
                    ok;
                {error, Reason} ->
                    logger:warning("noisegate_keys: could not update ~ts: ~p", [Path, Reason])
            end;
        {error, Reason} ->
            logger:warning("noisegate_keys: could not replace ~ts: ~p", [Path, Reason])
    end.

%% The identity key file: one line `noisegate-secret <curve> <base64secret>'.
%% The `noisegate-secret' marker keeps this format apart from the authorized
%% line format: the two can never be mistaken for each other. The file name
%% carries no meaning: the curve is in the line.
key_file_content(Curve, Secret) ->
    [secret_line(Curve, Secret)].

secret_line(Curve, Secret) ->
    iolist_to_binary(["noisegate-secret ", noisegate_curves:token(Curve), " ",
                      base64:encode(Secret), "\n"]).

%% Key generation for a curve delegates to `herrie_keypair:new/1', which asks
%% OTP `crypto' for the curve `herrie_crypto' maps it onto. A custom `keygen'
%% fun (injected by tests and tools that must control the generated key) still
%% returns a `{Public, Secret}' pair.
run_keygen(undefined, Curve) ->
    try herrie_keypair:new(Curve) of
        KeyPair ->
            {ok, full_seckey(Curve, KeyPair)}
    catch
        _:_ -> {error, keygen_failed}
    end;
run_keygen(Keygen, Curve) ->
    SecLen = noisegate_curves:seckey_len(Curve),
    try Keygen() of
        {_Pub, Secret} when byte_size(Secret) =:= SecLen ->
            {ok, Secret};
        _ ->
            {error, bad_keygen}
    catch
        _:_ -> {error, keygen_failed}
    end.

%% HERRIE-1.2.1-TODO: Once herrie 1.2.1 is released, `herrie_keypair:seckey/1'
%% will return the full secret `<<DHSec, KEMSec>>' for hybrid key pairs
%% (matching the wire/storage format). At that point, simplify this to:
%%   full_seckey(_Type, KeyPair) -> herrie_keypair:seckey(KeyPair).
%% For now we work around the limitation by extracting both parts manually.
full_seckey({hybrid, _DH, _KEM} = _Type, KeyPair) ->
    DhSec = herrie_keypair:seckey(herrie_keypair:dh_part(KeyPair)),
    KemSec = herrie_keypair:seckey(herrie_keypair:kem_part(KeyPair)),
    <<DhSec/binary, KemSec/binary>>;
full_seckey(_Type, KeyPair) ->
    herrie_keypair:seckey(KeyPair).

key_info(Curve, Secret, Generated) ->
    Pub = public_from_secret(Curve, Secret),
    #{public => Pub,
      secret => fun() -> Secret end,
      curve => Curve,
      fingerprint => fingerprint(Pub),
      generated => Generated}.

%% Derive the public key from the secret. For hybrid keys the secret is
%% `DHSec || KEMSec'; the KEM public key is embedded in the FIPS 203 secret
%% key (ML-KEM-1024: bytes 1536..1568).
%%
%% HERRIE-1.2.1-TODO: Once herrie 1.2.1 is released, `herrie_keypair:pubkey/1'
%% on a key pair created via `herrie_keypair:new/3' with the full secret may
%% be sufficient. Verify whether the KEM public key extraction from the FIPS
%% 203 form can be simplified. For now we extract it manually.
public_from_secret({hybrid, DH, mlkem1024} = Type, Secret) ->
    DhLen = herrie_crypto:dhlen(DH),
    <<DhSec:DhLen/binary, KemSec/binary>> = Secret,
    KemPub = binary:part(KemSec, 1536, 1568),
    DhPub = herrie_keypair:pubkey(herrie_keypair:new(DH, DhSec, undefined)),
    herrie_keypair:pubkey(
      herrie_keypair:new(Type, Secret, <<DhPub/binary, KemPub/binary>>));
public_from_secret(Curve, Secret) ->
    herrie_keypair:pubkey(herrie_keypair:new(Curve, Secret, undefined)).

read_key(Path) ->
    case file:read_link_info(Path) of
        {ok, #file_info{type = symlink}} ->
            {error, {symlink_refused, Path}};
        {ok, #file_info{type = regular, mode = Mode, size = Size}} ->
            if
                Mode band 8#077 =/= 0 ->
                    {error, {insecure_permissions, Path}};
                Size > ?MAX_KEY_FILE ->
                    {error, {bad_key, Path}};
                true ->
                    read_key_content(Path)
            end;
        {ok, _} ->
            {error, {not_regular_file, Path}};
        {error, enoent} ->
            missing;
        {error, Reason} ->
            {error, {Reason, Path}}
    end.

read_key_content(Path) ->
    case file:read_file(Path) of
        {ok, Bin} ->
            decode_key_file(Bin, Path);
        {error, Reason} ->
            {error, {Reason, Path}}
    end.

%% Reads the identity key file format: one line
%% `noisegate-secret <curve> <base64secret>'. The marker keeps the private
%% key format apart from the authorized line format: a private key line
%% dropped into an authorized directory is refused, and an authorized line is
%% not a valid identity key.
decode_key_file(Bin, Path) ->
    case [L || L <- binary:split(Bin, <<"\n">>, [global]), not blank(L)] of
        [Line] ->
            maybe
                {ok, Token, B64} ?= identity_line(Line),
                {ok, Curve} ?= identity_curve(Token, Path),
                {ok, Secret} ?= identity_secret(B64, Curve, Path),
                {ok, Curve, Secret}
            else
                {error, wrong_key_format} -> {error, {wrong_key_format, Path}};
                {error, _} = Error -> Error
            end;
        _ ->
            {error, {wrong_key_format, Path}}
    end.

identity_line(Line) ->
    case fields(Line) of
        [<<"noisegate-secret">>, Token, B64] ->
            {ok, Token, B64};
        _ ->
            {error, wrong_key_format}
    end.

identity_curve(Token, Path) ->
    case noisegate_curves:from_token(binary_to_list(Token)) of
        {ok, Curve} ->
            {ok, Curve};
        error ->
            {error, {unknown_curve, Path, Token}}
    end.

identity_secret(B64, Curve, Path) ->
    SecLen = noisegate_curves:seckey_len(Curve),
    case decode_key(B64) of
        {ok, Secret} when byte_size(Secret) =:= SecLen ->
            {ok, Secret};
        {ok, _} ->
            {error, {bad_key_length, Path, Curve, SecLen}};
        error ->
            {error, {bad_key, Path}}
    end.

decode_key(B64) ->
    try base64:decode(B64) of
        Key when byte_size(Key) > 0 ->
            {ok, Key};
        _ ->
            error
    catch
        _:_ -> error
    end.

%% Startup check: every authorized key must be a key of the node's own curve.
%% A valid key of another curve is an error naming the file and both curves;
%% it is never silently skipped. Malformed files and unsafe directories keep
%% their existing skip/refuse behavior and are reported here as errors too,
%% since an unreadable authorized directory is a startup problem as well.
-spec check_authorized_curves(noisegate_curves:curve(), opts()) -> ok | {error, term()}.
check_authorized_curves(NodeCurve, Opts) ->
    case foreign_entries(static_entries(Opts), NodeCurve) of
        [] ->
            check_dir_curves(dirs_for(Opts), NodeCurve);
        [Entry | _] ->
            {error, foreign_key_error(Entry, NodeCurve)}
    end.

check_dir_curves([], _NodeCurve) ->
    ok;
check_dir_curves([Dir | Rest], NodeCurve) ->
    maybe
        {ok, Entries, _Skips} ?= load_dir(Dir),
        [] ?= foreign_entries(Entries, NodeCurve),
        check_dir_curves(Rest, NodeCurve)
    else
        [Entry | _] -> {error, foreign_key_error(Entry, NodeCurve)};
        {error, _} = Error -> Error
    end.

foreign_entries(Entries, NodeCurve) ->
    [Entry || #{curve := Curve} = Entry <- Entries, Curve =/= NodeCurve].

foreign_key_error(#{file := File, curve := Curve}, NodeCurve) ->
    {foreign_authorized_key, File, Curve, NodeCurve}.

%% CLI helper: prints the authorized line of this node to stdout and the
%% fingerprint to stderr. Never generates a key. Halts with status 1 on error.
-spec print_public() -> ok.
print_public() ->
    Name = local_node_name(),
    case load_or_generate(Name, #{generate => false}) of
        {ok, Info} ->
            Pub = public(Info),
            Curve = curve(Info),
            Fp = fingerprint(Info),
            io:put_chars([authorized_line(Name, Pub, Curve)]),
            io:format(standard_error, "~ts~n", [Fp]);
        {error, Reason} ->
            fail("cannot load key: ~p", [Reason])
    end.

fail(Fmt, Args) ->
    io:format(standard_error, "noisegate_keys: " ++ Fmt ++ "~n", Args),
    erlang:halt(1).

%%
%% Public key helpers
%%

%% `SHA256:` followed by the unpadded base64 of the SHA-256 of the public key.
%% Accepts a bare public key or a `key_info()`.
-spec fingerprint(binary() | key_info()) -> binary().
fingerprint(#{fingerprint := Fingerprint}) -> Fingerprint;
fingerprint(PublicKey) when is_binary(PublicKey) ->
    <<"SHA256:", (base64:encode(crypto:hash(sha256, PublicKey),
                                #{padding => false}))/binary>>.

%%
%% key_info() accessors
%%

%% The public key (dhpklen bytes of the key's curve).
-spec public(key_info()) -> binary().
public(#{public := Public}) -> Public.

%% The secret key (dhlen bytes of the key's curve). Never log or print the result.
-spec secret(key_info()) -> binary().
secret(#{secret := Secret}) -> Secret().

%% The curve of the key, as stored in the key file.
-spec curve(key_info()) -> noisegate_curves:curve().
curve(#{curve := Curve}) -> Curve.

%% True when `load_or_generate/2` created this key.
-spec generated(key_info()) -> boolean().
generated(#{generated := Generated}) -> Generated.

%% The line to put in an authorized directory file:
%% The line to put in an authorized directory file, in the order used by ssh:
%% `noisegate-<curve> <base64key> <name>\\n'. The file that holds it must be
%% named `<Curve>_<Name>.pub' and must carry the same curve in the line.
-spec authorized_line(node_name(), binary(), noisegate_curves:curve()) -> binary().
authorized_line(NodeName, Key, Curve) ->
    {ok, Name} = name_to_binary(NodeName),
    iolist_to_binary(["noisegate-", noisegate_curves:token(Curve), " ",
                      base64:encode(Key), " ", Name, "\n"]).

%% Accepts a binary `name@host` of at most 255 bytes made of `[A-Za-z0-9_.-]`,
%% without `..` and without a leading `.` in either part. Creates no atoms.
-spec valid_node_name(term()) -> boolean().
valid_node_name(Name) when is_binary(Name), byte_size(Name) =< ?MAX_NAME ->
    case binary:split(Name, <<"@">>, [global]) of
        [Left, Right] ->
            valid_part(Left) andalso valid_part(Right)
                andalso binary:match(Name, <<"..">>) =:= nomatch;
        _ ->
            false
    end;
valid_node_name(_) ->
    false.

valid_part(<<>>) -> false;
valid_part(<<$., _/binary>>) -> false;
valid_part(Part) -> valid_chars(Part).

valid_chars(<<>>) -> true;
valid_chars(<<C, Rest/binary>>) when C >= $a, C =< $z;
                                     C >= $A, C =< $Z;
                                     C >= $0, C =< $9;
                                     C =:= $_; C =:= $.; C =:= $- ->
    valid_chars(Rest);
valid_chars(_) ->
    false.

%%
%% Authorization
%%

%% Checks a peer announced during a handshake. Only entries whose curve
%% matches `Opts`' `curve` setting (default: the curve of the default suite)
%% are candidates; a key authorized for another curve never matches. Touches
%% no files when `Name` is not a valid node name. Reads the authorized
%% directories and the static `authorized_keys` entries fresh on every call.
-spec check_peer(binary(), binary(), opts()) -> allowed | denied | unknown_name.
check_peer(Name, PublicKey, Opts) ->
    Curve = opts_curve(Opts),
    case valid_node_name(Name) of
        false ->
            unknown_name;
        true ->
            Entries = static_entries(Opts) ++ load_all(dirs_for(Opts)),
            case [K || #{name := N, key := K, curve := C} <- Entries,
                       N =:= Name, C =:= Curve] of
                [] ->
                    unknown_name;
                Keys ->
                    case matches(PublicKey, Keys) of
                        true -> allowed;
                        false -> denied
                    end
            end
    end.

%% Looks up the public key of a peer by name, using the same sources and
%% curve filter as `check_peer/3'. Identical duplicate entries count as one.
%% Two different keys for one name and key type give `ambiguous_peer_key'.
-spec lookup_peer(binary(), opts()) -> {ok, binary()} | {error, unknown_peer | ambiguous_peer_key}.
lookup_peer(Name, Opts) ->
    Curve = opts_curve(Opts),
    case valid_node_name(Name) of
        false ->
            {error, unknown_peer};
        true ->
            Entries = static_entries(Opts) ++ load_all(dirs_for(Opts)),
            Keys = lists:usort([K || #{name := N, key := K, curve := C} <- Entries,
                                     N =:= Name, C =:= Curve]),
            case Keys of
                [] ->
                    {error, unknown_peer};
                [Key] ->
                    {ok, Key};
                [_ | _] ->
                    {error, ambiguous_peer_key}
            end
    end.

%% hash_equals is evaluated for every key of equal length (no short-circuit on
%% the left operand); keys of another length never match.
matches(Pub, Keys) ->
    Size = byte_size(Pub),
    lists:foldl(fun(K, Acc) ->
                        (byte_size(K) =:= Size andalso crypto:hash_equals(K, Pub)) orelse Acc
                end, false, Keys).

%% Authorizes a peer by writing `<Curve>_<Name>.pub` into the first authorized
%% directory, where `<Curve>` is the `curve` setting of `Opts` (the prefix of
%% the file name). The file carries the same curve in its header line.
%% Idempotent for the same key. An optional single-line `comment` in `Opts` is
%% appended to the line (`name key comment`).
-spec add_peer(binary(), binary(), opts()) -> {ok, file:filename()} | {error, term()}.
add_peer(Name, PublicKey, Opts) ->
    Curve = opts_curve(Opts),
    case {valid_node_name(Name), is_binary(PublicKey)
          andalso noisegate_curves:valid_pubkey(Curve, PublicKey)} of
        {false, _} ->
            {error, invalid_name};
        {_, false} ->
            {error, invalid_key};
        {true, true} ->
            case comment_line(Opts) of
                {ok, Comment} ->
                    case dirs_for(Opts) of
                        [] ->
                            {error, no_authorized_dir};
                        [Dir | _] ->
                            add_peer_in(Dir, Name, Curve, PublicKey, Comment)
                    end;
                error ->
                    {error, invalid_comment}
            end
    end.

%% The optional `comment` must be a single line.
comment_line(Opts) ->
    case maps:find(comment, Opts) of
        error ->
            {ok, <<>>};
        {ok, C} ->
            case name_to_binary(C) of
                {ok, Bin} ->
                    case binary:match(Bin, [<<"\n">>, <<"\r">>, <<0>>]) of
                        nomatch -> {ok, string:trim(Bin)};
                        _ -> error
                    end;
                error ->
                    error
            end
    end.

add_peer_in(Dir, Name, Curve, Pub, Comment) ->
    case mkdir_p(Dir, 8#755) of
        ok ->
            Final = filename:join(Dir,
                                  noisegate_curves:authorized_file_name(Curve, Name)),
            Line = [case Comment of
                        <<>> -> authorized_line(Name, Pub, Curve);
                        _ -> <<(string:trim(authorized_line(Name, Pub, Curve), trailing))/binary,
                               " ", Comment/binary, "\n">>
                    end],
            case publish(Dir, Final, 8#644, Line) of
                ok ->
                    {ok, Final};
                {error, eexist} ->
                    LineBin = iolist_to_binary(Line),
                    case file:read_file(Final) of
                        {ok, LineBin} ->
                            {ok, Final};
                        {ok, _} ->
                            {error, {conflict, Final}};
                        {error, Reason} ->
                            {error, {Reason, Final}}
                    end;
                {error, Reason} ->
                    {error, {write_failed, Reason, Final}}
            end;
        {error, Reason} ->
            {error, {mkdir_failed, Reason, Dir}}
    end.

%% Deletes the files of `Name` whose key has fingerprint `Fingerprint`.
-spec remove_peer(binary(), string() | binary(), opts()) -> ok | {error, term()}.
remove_peer(Name, Fingerprint, Opts) ->
    Fp = unicode:characters_to_binary(Fingerprint),
    Matching = [P || #{file := P, name := N, key := K} <- load_all(dirs_for(Opts)),
                     N =:= Name, fingerprint(K) =:= Fp],
    Results = [file:delete(P) || P <- Matching],
    case {Matching, [R || {error, _} = R <- Results]} of
        {[], _} -> {error, not_found};
        {_, []} -> ok;
        {_, [Error | _]} -> Error
    end.

%% Lists the entries of the static `authorized_keys` setting and of all
%% authorized directories, with the same loader rules as `check_peer/3`.
%% Returns the entries and the files that were skipped (with the reason). A
%% directory that is refused (not a directory, writable by group/other,
%% unreadable) is an error; a missing directory is empty.
-spec list_peers(opts()) -> {ok, [peer_entry()], [skipped()]} | {error, term()}.
list_peers(Opts) ->
    list_peers_1(dirs_for(Opts), [static_entries(Opts)], []).

list_peers_1([], Entries, Skips) ->
    {ok, lists:append(lists:reverse(Entries)), lists:append(lists:reverse(Skips))};
list_peers_1([Dir | Rest], Entries, Skips) ->
    case load_dir(Dir) of
        {ok, E, S} -> list_peers_1(Rest, [E | Entries], [S | Skips]);
        {error, _} = Error -> Error
    end.

%% Creates the key directory (mode 0700) and the authorized directories (mode
%% 0755) of `NodeName`. Existing directories are left as they are; modes are
%% never loosened.
-spec ensure_dirs(node_name(), opts()) -> ok | {error, term()}.
ensure_dirs(NodeName, Opts) ->
    case name_to_binary(NodeName) of
        {ok, Bin} ->
            case valid_node_name(Bin) of
                true ->
                    KeyDir = node_key_dir(Bin, Opts),
                    ensure_dirs_1([{KeyDir, 8#700} | [{D, 8#755} || D <- authorized_dirs(Bin, Opts)]]);
                false ->
                    {error, invalid_node_name}
            end;
        error ->
            {error, invalid_node_name}
    end.

ensure_dirs_1([]) ->
    ok;
ensure_dirs_1([{Dir, Mode} | Rest]) ->
    case mkdir_p(Dir, Mode) of
        ok -> ensure_dirs_1(Rest);
        {error, Reason} -> {error, {mkdir_failed, Reason, Dir}}
    end.

%%
%% Static authorized keys
%%

%% The peer entries of the `authorized_keys` setting: `{Name, Key}` tuples,
%% authorized lines, or one multi-line string. Parsed like `.pub` files;
%% malformed entries are skipped with a warning.
static_entries(Opts) ->
    case setting(authorized_keys, Opts) of
        {ok, Value} ->
            static_entries_1(Value);
        error ->
            []
    end.

static_entries_1(Value) when is_list(Value), Value =/= [], is_integer(hd(Value)) ->
    static_entries_2([Value]);
static_entries_1(Value) when is_list(Value) ->
    static_entries_2(Value);
static_entries_1(Value) ->
    static_entries_2([Value]).

static_entries_2(Items) ->
    Lines = lists:append([static_item(Item) ||
                             Item <- Items, Item =/= "", Item =/= <<>>]),
    lists:append([static_entry(Line) || Line <- Lines]).

%% `{Curve, Key, Name}` tuples authorize like .pub files: the curve is a token
%% (`"25519"', `"P384"', ...) or a curve atom, and is stated in the tuple.
static_item({Curve, Key, Name}) ->
    case {tuple_curve(Curve), key_to_b64(Key), name_to_binary(Name)} of
        {{ok, CurveAtom}, {ok, KeyBin}, {ok, NameBin}} ->
            [<<"noisegate-", (token(CurveAtom))/binary, " ", KeyBin/binary,
              " ", NameBin/binary>>];
        _ ->
            warn(?STATIC_FILE,
                 io_lib:format("invalid authorized_keys entry: ~0tp", [{Curve, Key, Name}])),
            []
    end;
%% Text entries are entry lines `noisegate-<curve> <base64key> <name>
%% [comment]'; each line carries its own curve.
static_item(Line) when is_binary(Line) ->
    static_text_lines(Line);
static_item(Line) when is_list(Line), Line =/= [] ->
    case name_to_binary(Line) of
        {ok, Bin} ->
            static_text_lines(Bin);
        error ->
            warn(?STATIC_FILE,
                 io_lib:format("invalid authorized_keys entry: ~0tp", [Line])),
            []
    end;
static_item(Other) ->
    warn(?STATIC_FILE,
         io_lib:format("invalid authorized_keys entry: ~0tp", [Other])),
    [].

tuple_curve(Curve) when is_atom(Curve) ->
    case noisegate_curves:supported(Curve) of
        true -> {ok, Curve};
        false -> error
    end;
tuple_curve(Token) when is_binary(Token); is_list(Token) ->
    maybe
        {ok, Bin} ?= name_to_binary(Token),
        noisegate_curves:from_token(binary_to_list(string:trim(Bin)))
    else
        error -> error
    end;
tuple_curve(_) ->
    error.

token(Curve) ->
    list_to_binary(noisegate_curves:token(Curve)).

static_text_lines(Bin) ->
    [Line || Line <- binary:split(Bin, <<"\n">>, [global]), not blank(Line)].

static_entry(Line) ->
    case parse_entry(Line) of
        {ok, Curve, Key, Name, Comment} ->
            [#{name => Name, key => Key, curve => Curve,
               fingerprint => binary_to_list(fingerprint(Key)),
               comment => Comment, file => ?STATIC_FILE, dir => ?STATIC_FILE,
               static => true}];
        {error, Why} ->
            warn(?STATIC_FILE,
                 io_lib:format("malformed authorized_keys entry: ~p", [Why])),
            []
    end.

%% The key of an authorized_keys tuple: canonical base64 text, or a raw key of
%% any supported curve.
key_to_b64(Raw) when is_binary(Raw), byte_size(Raw) > 0 ->
    case canonical_base64(Raw) of
        {ok, _} -> {ok, Raw};
        error -> {ok, base64:encode(Raw)}
    end;
key_to_b64(B64) when is_binary(B64); is_list(B64) ->
    case name_to_binary(B64) of
        {ok, Bin} -> {ok, Bin};
        error -> error
    end;
key_to_b64(_) ->
    error.

canonical_base64(Bin) ->
    try base64:decode(Bin) of
        Decoded ->
            case base64:encode(Decoded) =:= Bin of
                true -> {ok, Decoded};
                false -> error
            end
    catch
        _:_ -> error
    end.

%%
%% Loader
%%

load_all(Dirs) ->
    lists:append([case load_dir(D) of
                      {ok, Entries, _Skips} -> Entries;
                      {error, _} -> []
                  end || D <- Dirs]).

%% The single loader behind check_peer/3, remove_peer/3 and list_peers/1.
load_dir(Dir) ->
    case file:read_file_info(Dir) of
        {ok, #file_info{type = directory, mode = Mode}} ->
            case Mode band 8#022 =/= 0 of
                true ->
                    refuse(Dir, group_or_other_writable, "directory writable by group/other, refused");
                false ->
                    list_dir(Dir)
            end;
        {ok, _} ->
            refuse(Dir, not_a_directory, "not a directory");
        {error, enoent} ->
            {ok, [], []};
        {error, Reason} ->
            refuse(Dir, {cannot_read, Reason}, io_lib:format("cannot read directory: ~p", [Reason]))
    end.

refuse(Dir, Why, Msg) ->
    warn(Dir, Msg),
    {error, {refused_dir, Dir, Why}}.

list_dir(Dir) ->
    case file:list_dir(Dir) of
        {ok, Names} ->
            Items = lists:append([load_file(Dir, N) || N <- lists:sort(Names)]),
            {ok, [E || {entry, E} <- Items], [S || {skip, S} <- Items]};
        {error, Reason} ->
            refuse(Dir, {cannot_list, Reason}, io_lib:format("cannot list directory: ~p", [Reason]))
    end.

load_file(_Dir, [$. | _]) ->
    [];
load_file(Dir, Name) ->
    case filename:extension(Name) of
        ".pub" -> load_pub(Dir, filename:join(Dir, Name));
        _ -> []
    end.

load_pub(Dir, Path) ->
    case file:read_link_info(Path) of
        {ok, #file_info{type = symlink}} ->
            [skip(Path, symlink_refused, "symlink refused")];
        {ok, #file_info{type = regular, size = Size, mode = Mode}} ->
            if
                Size > ?MAX_PUB_FILE ->
                    [skip(Path, too_large, "file too large, skipped")];
                Mode band 8#022 =/= 0 ->
                    [skip(Path, group_or_other_writable, "file writable by group/other, refused")];
                true ->
                    read_pub(Dir, Path)
            end;
        {ok, _} ->
            [];
        {error, Reason} ->
            [skip(Path, {cannot_stat, Reason}, io_lib:format("cannot stat: ~p", [Reason]))]
    end.

read_pub(Dir, Path) ->
    case file:read_file(Path) of
        {ok, Bin} when byte_size(Bin) =< ?MAX_PUB_FILE ->
            load_pub_content(Dir, Path, Bin);
        {ok, _} ->
            [skip(Path, too_large, "file too large, skipped")];
        {error, Reason} ->
            [skip(Path, {cannot_read, Reason}, io_lib:format("cannot read: ~p", [Reason]))]
    end.

%% The curve appears in two places: as the `<Curve>_' prefix of the file name
%% and in the entry line, which is authoritative. When they disagree the key
%% is rejected with an error naming both curves; the file is never read under
%% either curve alone.
load_pub_content(Dir, Path, Bin) ->
    case noisegate_curves:parse_authorized_file_name(filename:basename(Path)) of
        {ok, PrefixCurve, _Name} ->
            case parse_pub_file(Bin) of
                {ok, LineCurve, Key, Name, Comment} when LineCurve =:= PrefixCurve ->
                    [{entry, #{name => Name, key => Key, curve => LineCurve,
                               fingerprint => binary_to_list(fingerprint(Key)),
                               comment => Comment, file => Path, dir => Dir}}];
                {ok, LineCurve, _K, _N, _C} ->
                    [skip(Path, {curve_prefix_mismatch, PrefixCurve, LineCurve},
                          io_lib:format("curve prefix ~ts does not match the curve in the "
                                        "entry line ~ts, regenerate or rename the key",
                                        [noisegate_curves:token(PrefixCurve),
                                         noisegate_curves:token(LineCurve)]))];
                {error, wrong_key_format} ->
                    [skip(Path, {wrong_key_format, PrefixCurve},
                          "wrong key file format without a curve in the entry line, "
                          "regenerate or rename the key")];
                {error, Why} ->
                    [skip(Path, {malformed, Why}, io_lib:format("malformed entry: ~p", [Why]))]
            end;
        {error, missing_prefix} ->
            [skip(Path, missing_curve_prefix,
                  "missing curve prefix in the file name, regenerate or rename the key")];
        {error, unknown_curve} ->
            [skip(Path, unknown_curve_prefix,
                  "unknown curve prefix in the file name, regenerate or rename the key")]
    end.

skip(Path, Reason, Msg) ->
    warn(Path, Msg),
    {skip, #{file => Path, reason => Reason}}.

%% Parses a key file: one entry line
%% `noisegate-<curve> <base64key> <name> [comment]'.
parse_pub_file(Bin) ->
    Lines = [L || L <- binary:split(Bin, <<"\n">>, [global]), not blank(L)],
    case Lines of
        [Line] ->
            case fields(Line) of
                [_, _, _ | _] = Fields ->
                    parse_entry_fields(Fields);
                _ ->
                    {error, wrong_key_format}
            end;
        [] ->
            {error, wrong_key_format};
        _ ->
            {error, not_one_line}
    end.

parse_entry(Line) ->
    parse_entry_fields(fields(Line)).

parse_entry_fields([<<"noisegate-", Token/binary>>, B64, Name | Comment]) ->
    maybe
        {ok, Curve} ?= entry_curve(Token, Name),
        {ok, Key} ?= entry_key(Curve, B64),
        {ok, Curve, Key, Name, iolist_to_binary(lists:join(<<" ">>, Comment))}
    else
        {error, _} = Error -> Error
    end;
parse_entry_fields(_) ->
    {error, wrong_key_format}.

entry_curve(Token, Name) ->
    case noisegate_curves:from_token(binary_to_list(Token)) of
        {ok, Curve} ->
            case valid_node_name(Name) of
                true ->
                    {ok, Curve};
                false ->
                    {error, invalid_name}
            end;
        error ->
            {error, {unknown_curve, Token}}
    end.

entry_key(Curve, B64) ->
    case decode_key(B64) of
        {ok, Key} ->
            case noisegate_curves:valid_pubkey(Curve, Key) of
                true ->
                    {ok, Key};
                false ->
                    {error, invalid_key}
            end;
        error ->
            {error, invalid_key}
    end.

fields(Line) ->
    binary:split(Line, [<<" ">>, <<"\t">>, <<"\r">>], [global, trim_all]).

blank(Line) ->
    re:run(Line, <<"^[ \t\r]*$">>, [{capture, none}]) =:= match.

warn(Path, Msg) ->
    logger:warning("noisegate_keys: ~ts: ~ts", [Path, Msg]).

%%
%% File helpers
%%

%% Creates Dir (and missing parents); only a newly created Dir gets Mode.
mkdir_p(Dir, Mode) ->
    case file:make_dir(Dir) of
        ok ->
            file:change_mode(Dir, Mode);
        {error, eexist} ->
            case filelib:is_dir(Dir) of
                true -> ok;
                false -> {error, eexist}
            end;
        {error, enoent} ->
            case filename:dirname(Dir) of
                Dir ->
                    {error, enoent};
                Parent ->
                    case mkdir_p(Parent, 8#755) of
                        ok -> mkdir_p(Dir, Mode);
                        {error, _} = Error -> Error
                    end
            end;
        {error, _} = Error ->
            Error
    end.

%% Writes Content to a temp file in Dir (mode set before any content is
%% written), then hard-links it to Final. Fails with eexist if Final exists.
publish(Dir, Final, Mode, Content) ->
    Tmp = filename:join(Dir, tmp_name()),
    case file:open(Tmp, [write, exclusive, raw, binary]) of
        {ok, Fd} ->
            Written = write_synced(Fd, Tmp, Mode, Content),
            _ = file:close(Fd),
            Result = case Written of
                         ok -> file:make_link(Tmp, Final);
                         {error, _} = Error -> Error
                     end,
            _ = file:delete(Tmp),
            Result;
        {error, _} = Error ->
            Error
    end.

write_synced(Fd, Tmp, Mode, Content) ->
    case file:change_mode(Tmp, Mode) of
        ok ->
            case file:write(Fd, Content) of
                ok -> file:sync(Fd);
                {error, _} = Error -> Error
            end;
        {error, _} = Error ->
            Error
    end.

tmp_name() ->
    ".noisegate-tmp-" ++ os:getpid() ++ "-"
        ++ binary_to_list(binary:encode_hex(crypto:strong_rand_bytes(8), lowercase)).

to_list(B) when is_binary(B) -> binary_to_list(B);
to_list(L) when is_list(L) -> L.

name_to_binary(N) when is_binary(N) -> {ok, N};
name_to_binary(N) when is_atom(N) -> {ok, atom_to_binary(N, utf8)};
name_to_binary(N) when is_list(N) ->
    try {ok, unicode:characters_to_binary(N)} of
        {ok, B} when is_binary(B) -> {ok, B};
        _ -> error
    catch
        _:_ -> error
    end;
name_to_binary(_) ->
    error.
