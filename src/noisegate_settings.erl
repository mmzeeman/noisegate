%% @author MM Zeeman <mm@z33m4n.nl>
%% @copyright 2026 MM Zeeman
%% @doc Parsing and loading settings from an Erlang-term optfile.
%% @end

%% Copyright 2026 MM Zeeman <mm@z33m4n.nl>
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

-module(noisegate_settings).

-export([parse/0, parse/1, read_optfile/1]).

-spec parse() -> {ok, map()} | {error, term()}.
parse() ->
    parse(#{}).

%% The `optfile` option selects the file to parse directly, taking precedence
%% over the `-noisegate_optfile` argument and the `NOISEGATE_OPTFILE`
%% environment variable.
-spec parse(map()) -> {ok, map()} | {error, term()}.
parse(Opts) when is_map(Opts) ->
    case optfile_settings(Opts) of
        {ok, File} ->
            settings(File);
        {error, _} = Error ->
            Error
    end;
parse(_) ->
    {error, bad_options}.

%% The optfile is authoritative; omitted settings fall back to the built-in
%% defaults. The returned map keeps the structure expected by
%% `noisegate_dist_config`.
settings(File) ->
    case {noisegate_protocol:sender_policy(policy_settings(File)),
          noisegate_protocol:receiver_policy(policy_settings(File)),
          carrier_values(File)}
    of
        {{ok, SenderPolicy}, {ok, ReceiverPolicy}, {ok, Carrier}} ->
            {ok, Carrier#{sender_policy => SenderPolicy,
                          receiver_policy => ReceiverPolicy}
            };
        {{error, _}=Error, _, _} -> Error;
        {_, {error, _}=Error, _} -> Error;
        {_, _, {error, _}=Error} -> Error
    end.

carrier_values(File) ->
    Values = [{handshake_timeout_ms,
               file_value("handshake_timeout_ms", File, "5000"),
               5000, "a positive integer"},
              {send_timeout_ms,
               file_value("send_timeout_ms", File, "30000"),
               30000, "a positive integer"},
              {max_pending,
               file_value("max_pending", File, "64"),
               64, "a positive integer"},
              {clock_skew_ms,
               file_value("clock_skew_ms", File, "120000"),
               120000, "a positive integer"},
              {replay_cache_max,
               file_value("replay_cache_max", File, "10000"),
               10000, "a positive integer"}],
    maybe
        {ok, Parsed} ?= parse_positive_values(Values, #{}),
        {ok, Suite} ?= parse_suite(file_value("suite", File, "aesgcm_sha256_25519_mlkem768")),
        {ok, AcceptSuites} ?= parse_accept_suites(file_value("accept_suites", File, undefined),
                                                   Suite),
        KeyOptions = key_option_settings(File),
        HsOpts = Parsed#{suite => Suite,
                         accept_suites => AcceptSuites},
        {ok, #{suite => Suite,
               accept_suites => AcceptSuites,
               hs_opts => HsOpts,
               key_options => KeyOptions,
               max_pending => maps:get(max_pending, Parsed),
               clock_skew_ms => maps:get(clock_skew_ms, Parsed),
               replay_cache_max => maps:get(replay_cache_max, Parsed),
               send_timeout_ms =>
                   maps:get(send_timeout_ms, Parsed)}}
    else
        {error, _} = Error -> Error
    end.

key_option_settings(File) ->
    lists:foldl(fun(Key, Acc) ->
                        case maps:find(Key, File) of
                            {ok, Value} -> maps:put(option_atom(Key), Value, Acc);
                            error -> Acc
                        end
                end,
                #{},
                key_option_keys()).

key_option_keys() ->
    ["dir",
     "key_file",
     "generate",
     "authorized_dirs",
     "authorized_keys"].

policy_settings(File) ->
    lists:foldl(fun(Key, Acc) ->
                        case maps:find(Key, File) of
                            {ok, Value} -> maps:put(option_atom(Key), Value, Acc);
                            error -> Acc
                        end
                end,
                #{},
                policy_keys()).

policy_keys() ->
    ["chunk_size",
     "padding",
     "compression",
     "rekey_after",
     "max_packet",
     "accept_compression",
     "max_bytes_without_rekey"].

option_atom("dir") -> dir;
option_atom("generate") -> generate;
option_atom("authorized_dirs") -> authorized_dirs;
option_atom("authorized_keys") -> authorized_keys;
option_atom("key_file") -> key_file;
option_atom("chunk_size") -> chunk_size;
option_atom("padding") -> padding;
option_atom("compression") -> compression;
option_atom("rekey_after") -> rekey_after;
option_atom("max_packet") -> max_packet;
option_atom("accept_compression") -> accept_compression;
option_atom("max_bytes_without_rekey") -> max_bytes_without_rekey;
option_atom("handshake_timeout_ms") -> handshake_timeout_ms;
option_atom("suite") -> suite;
option_atom("accept_suites") -> accept_suites;
option_atom("max_pending") -> max_pending;
option_atom("send_timeout_ms") -> send_timeout_ms;
option_atom("clock_skew_ms") -> clock_skew_ms;
option_atom("replay_cache_max") -> replay_cache_max.

file_value(Key, File, Default) ->
    maps:get(Key, File, Default).

parse_positive_values([], Acc) ->
    {ok, Acc};
parse_positive_values([{Key, Value, Default, Allowed} | Rest], Acc) ->
    case positive_integer(Value) of
        {ok, Integer} ->
            parse_positive_values(Rest, maps:put(Key, Integer, Acc));
        error ->
            case Value of
                undefined ->
                    parse_positive_values(Rest, maps:put(Key, Default, Acc));
                _ ->
                    {error, {invalid_setting, Key, Value, Allowed}}
            end
    end.

positive_integer(Value) when is_integer(Value), Value > 0 ->
    {ok, Value};
positive_integer(Value) when is_list(Value); is_binary(Value) ->
    try string:to_integer(to_list(Value)) of
        {Integer, ""} when Integer > 0 ->
            {ok, Integer};
        _ -> error
    catch
        _:_ -> error
    end;
positive_integer(_) ->
    error.

parse_suite(Value) ->
    case suite_atom(Value) of
        {ok, _} = Ok ->
            Ok;
        error ->
            {error, {invalid_setting, suite, Value, allowed_suites()}}
    end.

parse_accept_suites(undefined, Suite) ->
    {ok, [noisegate_protocol:suite_combo(Suite)]};
parse_accept_suites(Value, _Suite) ->
    parse_suites(Value).

parse_suites(Value) when is_list(Value), Value =/= [], is_atom(hd(Value)) ->
    case lists:all(fun(Combo) -> combo_atom(Combo) =/= error end, Value) of
        true ->
            {ok, Value};
        false ->
            invalid_suites(Value)
    end;
parse_suites(Value) when is_list(Value); is_binary(Value) ->
    Names = [string:trim(Name) || Name <- string:split(to_list(Value), ",", all)],
    case Names =/= [] andalso lists:all(fun(Name) -> Name =/= "" end, Names) of
        true ->
            case [Combo || Name <- Names, {ok, Combo} <- [combo_atom(Name)]] of
                Combos when length(Combos) =:= length(Names) ->
                    {ok, Combos};
                _ ->
                    invalid_suites(Value)
            end;
        false -> invalid_suites(Value)
    end;
parse_suites(Value) ->
    invalid_suites(Value).

%% Accepts a suite atom or its name as a string or binary. The names are
%% looked up without creating atoms.
suite_atom(Suite) when is_atom(Suite) ->
    case lists:member(Suite, noisegate_protocol:known_suites()) of
        true -> {ok, Suite};
        false -> error
    end;
suite_atom(Value) when is_list(Value); is_binary(Value) ->
    Bin = unicode:characters_to_binary(Value),
    case [Suite || Suite <- noisegate_protocol:known_suites(),
                   atom_to_binary(Suite, utf8) =:= Bin] of
        [Suite] -> {ok, Suite};
        _ -> error
    end;
suite_atom(_) ->
    error.

%% The accept list holds cipher/hash combinations: the accept_suites setting
%% is a list of the combination names, applied by the responder to the curve
%% of its own key. Curve-suffixed suite names are not valid accept lists.
combo_atom(Combo) when is_atom(Combo) ->
    case lists:member(Combo, noisegate_protocol:known_combos()) of
        true -> {ok, Combo};
        false -> error
    end;
combo_atom(Value) when is_list(Value); is_binary(Value) ->
    Bin = unicode:characters_to_binary(Value),
    case [Combo || Combo <- noisegate_protocol:known_combos(),
                   atom_to_binary(Combo, utf8) =:= Bin] of
        [Combo] -> {ok, Combo};
        _ -> error
    end;
combo_atom(_) ->
    error.

allowed_suites() ->
    lists:flatten(lists:join(" | ", [atom_to_list(S) || S <- noisegate_protocol:known_suites()])).

invalid_suites(Value) ->
    {error, {invalid_setting, accept_suites, Value,
             "comma-separated cipher/hash combinations: " ++
                 lists:join(", ", [atom_to_list(C) || C <- noisegate_protocol:known_combos()])}}.
to_list(Value) when is_binary(Value) ->
    unicode:characters_to_list(Value);
to_list(Value) when is_list(Value) ->
    Value.

%%
%% Config file (-noisegate_optfile)
%%

%% Locates the config file: the `optfile` option, a `-noisegate_optfile Path`
%% argument, or the `NOISEGATE_OPTFILE` environment variable, in that order.
optfile_settings(Opts) ->
    case optfile_path(Opts) of
        undefined ->
            {ok, #{}};
        Path ->
            read_optfile(Path)
    end.

optfile_path(Opts) ->
    case maps:find(optfile, Opts) of
        {ok, Path} ->
            Path;
        error ->
            init_optfile_path()
    end.

init_optfile_path() ->
    case init:get_argument(noisegate_optfile) of
        {ok, Groups} ->
            case [P || G <- Groups, P <- G] of
                [] -> env_optfile();
                [Path | _] -> Path
            end;
        error ->
            env_optfile()
    end.

env_optfile() ->
    case os:getenv("NOISEGATE_OPTFILE") of
        false -> undefined;
        "" -> undefined;
        Path -> Path
    end.

%% Reads a config file in the spirit of `-ssl_dist_optfile`: Erlang term
%% syntax, one `{Key, Value}` tuple per setting, for example `{suite,
%% aesgcm_blake2b}.` or `{authorized_keys, [{"448", "base64key", "a@h"}]}.`.
%% Values accept the native terms and their string forms.
%%
%% The file is read through `erl_prim_loader:read_file/1`, like
%% `-ssl_dist_optfile`, so it can live in an archive or be fetched by a
%% custom loader. The content is parsed as data terms only; unlike
%% `-ssl_dist_optfile` nothing is evaluated.
-spec read_optfile(file:filename()) -> {ok, map()} | {error, term()}.
read_optfile(Path) ->
    case erl_prim_loader:read_file(Path) of
        {ok, Binary} ->
            consult_binary(Binary, Path);
        error ->
            {error, {bad_optfile, Path, not_found}}
    end.

consult_binary(Binary, Path) ->
    Encoding =
        case epp:read_encoding_from_binary(Binary) of
            none -> latin1;
            Enc -> Enc
        end,
    case unicode:characters_to_list(Binary, Encoding) of
        {error, _Done, Rest} ->
            {error, {bad_optfile, Path, {encoding_error, Rest}}};
        {incomplete, _Done, Rest} ->
            {error, {bad_optfile, Path, {encoding_incomplete, Rest}}};
        String when is_list(String) ->
            case consult_string(String) of
                {ok, Terms} ->
                    file_settings(Terms, Path, #{});
                {error, Reason} ->
                    {error, {bad_optfile, Path, Reason}}
            end
    end.

%% Same scanning as `file:consult`: terms separated by dots, nothing evaluated.
consult_string(String) ->
    scan_terms(erl_scan:tokens([], String, 1), []).

scan_terms({more, Cont}, Acc) ->
    scan_terms(erl_scan:tokens(Cont, eof, 1), Acc);
scan_terms({done, {eof, _}, _}, Acc) ->
    {ok, lists:reverse(Acc)};
scan_terms({done, {error, Info, _End}, _}, _Acc) ->
    {error, Info};
scan_terms({done, {ok, Tokens, End}, Rest}, Acc) ->
    case erl_parse:parse_term(Tokens) of
        {ok, Term} ->
            scan_terms(erl_scan:tokens([], Rest, End), [Term | Acc]);
        {error, Info} ->
            {error, Info}
    end.

file_settings([], _Path, Acc) ->
    {ok, Acc};
file_settings([{Key, Value} | Rest], Path, Acc) ->
    case file_key(Key) of
        {ok, StringKey} ->
            case expand_env(Value) of
                {ok, Expanded} ->
                    file_settings(Rest, Path, Acc#{StringKey => Expanded});
                missing ->
                    file_settings(Rest, Path, Acc);
                {error, Why} ->
                    {error, {bad_optfile, Path, Why}}
            end;
        error ->
            {error, {bad_optfile, Path, {invalid_key, Key}}}
    end;
file_settings([Term | _], Path, _Acc) ->
    {error, {bad_optfile, Path, {invalid_term, Term}}}.

file_key(Key) when is_atom(Key) ->
    {ok, atom_to_list(Key)};
file_key(Key) when is_binary(Key) ->
    {ok, binary_to_list(Key)};
file_key(Key) when is_list(Key) ->
    {ok, Key};
file_key(_) ->
    error.

%% Values of the form `{env, "VAR"}` are read from the OS environment. An
%% unset or empty variable removes the setting (the default applies); inside
%% lists, `{env, "VAR"}` items expand in place and missing ones are dropped.
%% A third element provides a fallback: `{env, "VAR", Default}` expands to
%% Default when the variable is unset or empty.
%%
%% Values of the form `{file, "PATH"}` are read from the file through
%% `erl_prim_loader:read_file/1`, like the config file itself, so the file can
%% live in an archive or be fetched by a custom loader. Trailing newlines are
%% stripped. A missing or unreadable file fails with `{file_error, Path}`.
%% The path itself may be dynamic, for example `{file, {env, "FILENAME"}}` or
%% `{file, {env, "FILENAME", "default/path"}}`.
expand_env({env, Var}) ->
    env_value(Var);
expand_env({env, Var, Default}) ->
    case env_value(Var) of
        {ok, Value} -> {ok, Value};
        missing -> expand_env(Default);
        {error, _} = Error -> Error
    end;
expand_env({file, Path}) ->
    case expand_env(Path) of {ok, Resolved} ->
            file_value(Resolved);
        missing -> {error, {file_error, Path}};
        {error, _} = Error -> Error
    end;
expand_env(Value) when is_list(Value), Value =/= [], not is_integer(hd(Value)) ->
    expand_env_items(Value, []);
expand_env(Value) ->
    {ok, Value}.

file_value(Path) when is_list(Path), Path =/= [], is_integer(hd(Path)) ->
    case erl_prim_loader:read_file(Path) of
        {ok, Binary} ->
            {ok, trim_newlines(chars_to_list(Binary))};
        error ->
            {error, {file_error, Path}}
    end;
file_value(Path) ->
    {error, {invalid_file, Path}}.

chars_to_list(Binary) ->
    case unicode:characters_to_list(Binary, utf8) of
        List when is_list(List) -> List;
        _ -> unicode:characters_to_list(Binary, latin1)
    end.

trim_newlines(String) ->
    lists:reverse(skip_newlines(lists:reverse(String))).

skip_newlines([C | Rest]) when C =:= $\n; C =:= $\r ->
    skip_newlines(Rest);
skip_newlines(String) ->
    String.

expand_env_items([], Acc) ->
    {ok, lists:reverse(Acc)};
expand_env_items([Item | Rest], Acc) ->
    case expand_env(Item) of
        {ok, Expanded} ->
            expand_env_items(Rest, [Expanded | Acc]);
        missing ->
            expand_env_items(Rest, Acc);
        {error, _} = Error ->
            Error
    end.

env_value(Var) when is_list(Var), Var =/= [], is_integer(hd(Var)) ->
    case os:getenv(Var, "") of
        "" -> missing;
        Value -> {ok, Value}
    end;
env_value(Var) ->
    {error, {invalid_env, Var}}.
