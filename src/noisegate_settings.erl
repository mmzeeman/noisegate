%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Parsing and loading settings via cli and config file.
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

-module(noisegate_settings).

-export([parse/0, parse/1, parse/3, parse/4, read_optfile/1]).

-spec parse() -> {ok, map()} | {error, term()}.
parse() ->
    parse(#{}).

-spec parse(map()) -> {ok, map()} | {error, term()}.
parse(Opts) when is_map(Opts) ->
    Flags = argument_settings(),
    Env = environment_settings(),
    case optfile_settings(Opts, Flags, Env) of
        {ok, File} ->
            parse(Opts, Flags, Env, File);
        {error, _} = Error ->
            Error
    end;
parse(_) ->
    {error, bad_options}.

-spec parse(map(), map(), map()) -> {ok, map()} | {error, term()}.
parse(Opts, Flags, Env)
  when is_map(Opts), is_map(Flags), is_map(Env) ->
    parse(Opts, Flags, Env, #{});
parse(_, _, _) ->
    {error, bad_options}.

%% The fourth layer holds the settings of a `-noisegate_optfile` config file
%% (string keys), with the lowest precedence above the defaults.
-spec parse(map(), map(), map(), map()) -> {ok, map()} | {error, term()}.
parse(Opts, Flags, Env, File)
  when is_map(Opts), is_map(Flags), is_map(Env), is_map(File) ->
    Layers = [policy_layer(Opts), policy_layer(Flags), policy_layer(Env),
              policy_layer(File)],
    case {noisegate_protocol:sender_policy(Layers),
          noisegate_protocol:receiver_policy(Layers),
          carrier_values(Opts, Flags, Env, File)}
    of
        {{ok, SenderPolicy}, {ok, ReceiverPolicy}, {ok, Carrier}} ->
            {ok, Carrier#{sender_policy => SenderPolicy,
                          receiver_policy => ReceiverPolicy}
            };
        {{error, _}=Error, _, _} -> Error;
        {_, {error, _}=Error, _} -> Error;
        {_, _, {error, _}=Error} -> Error
    end;
parse(_, _, _, _) ->
    {error, bad_options}.

carrier_values(Opts, Flags, Env, File) ->
    Values = [{handshake_timeout_ms,
               effective("handshake_timeout_ms", Opts, Flags, Env, File, "5000"),
               5000, "a positive integer"},
              {send_timeout_ms,
               effective("send_timeout_ms", Opts, Flags, Env, File, "30000"),
               30000, "a positive integer"},
              {max_pending,
               effective("max_pending", Opts, Flags, Env, File, "64"),
               64, "a positive integer"}],
    case parse_positive_values(Values, #{}) of
        {ok, Parsed} ->
            case parse_suite(effective("suite", Opts, Flags, Env, File,
                                       "aesgcm_sha512")) of
                {ok, Suite} ->
                    case parse_suites(effective("accept_suites", Opts, Flags,
                                                Env, File, "aesgcm_sha512")) of
                        {ok, AcceptSuites} ->
                            KeyOptions = key_option_settings(Opts, Flags, Env, File),
                            HsOpts = Parsed#{suite => Suite,
                                             accept_suites => AcceptSuites},
                            {ok, #{suite => Suite,
                                   accept_suites => AcceptSuites,
                                   hs_opts => HsOpts,
                                   key_options => KeyOptions,
                                   max_pending => maps:get(max_pending, Parsed),
                                   send_timeout_ms =>
                                       maps:get(send_timeout_ms, Parsed)}};
                        {error, _} = Error -> Error
                    end;
                {error, _} = Error -> Error
            end;
        {error, _} = Error -> Error
    end.

argument_settings() ->
    case init:get_argument(noisegate) of
        {ok, Groups} ->
            lists:foldl(fun add_argument_group/2, #{}, Groups);
        error ->
            #{}
    end.

add_argument_group(Group, Acc) ->
    add_argument_pairs(Group, Acc).

add_argument_pairs([Key, Value | Rest], Acc) ->
    Acc1 = case maps:is_key(Key, Acc) of
               true -> Acc;
               false -> maps:put(Key, Value, Acc)
           end,
    add_argument_pairs(Rest, Acc1);
add_argument_pairs(_, Acc) ->
    Acc.

environment_settings() ->
    lists:foldl(fun(Key, Acc) ->
                        EnvKey = "NOISEGATE_" ++ string:uppercase(Key),
                        case env_value(EnvKey) of
                            {ok, Value} -> maps:put(Key, Value, Acc);
                            missing -> Acc
                        end
                end,
                #{},
                option_keys()).

key_option_settings(Opts, Flags, Env, File) ->
    lists:foldl(fun(Key, Acc) ->
                        case effective(Key, Opts, Flags, Env, File, undefined) of
                            undefined -> Acc;
                            Value -> maps:put(option_atom(Key), Value, Acc)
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

option_keys() ->
    ["optfile",
     "chunk_size",
     "padding",
     "compression",
     "rekey_after",
     "max_packet",
     "accept_compression",
     "max_bytes_without_rekey",
     "handshake_timeout_ms",
     "suite",
     "accept_suites",
     "max_pending",
     "send_timeout_ms" | key_option_keys()].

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
option_atom("optfile") -> optfile;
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
option_atom("send_timeout_ms") -> send_timeout_ms.

effective(Key, Opts, Flags, Env, Default) ->
    case setting_find(Key, option_atom(Key), Opts) of
        {ok, Value} -> Value;
        error ->
            case maps:find(Key, Flags) of
                {ok, Value} -> Value;
                error ->
                    case maps:find(Key, Env) of
                        {ok, Value} -> Value;
                        error ->
                            Default
                    end
            end
    end.

effective(Key, Opts, Flags, Env, File, Default) ->
    case effective(Key, Opts, Flags, Env, undefined) of
        undefined ->
            case maps:find(Key, File) of
                {ok, Value} -> Value;
                error -> Default
            end;
        Value ->
            Value
    end.

policy_layer(Settings) ->
    lists:foldl(fun(Key, Acc) ->
                        AtomKey = option_atom(Key),
                        case setting_find(Key, AtomKey, Settings) of
                            {ok, Value} -> maps:put(AtomKey, Value, Acc);
                            error -> Acc
                        end
                end,
                #{},
                policy_keys()).

setting_find(StringKey, AtomKey, Settings) ->
    case maps:find(AtomKey, Settings) of
        {ok, _} = Found -> Found;
        error -> maps:find(StringKey, Settings)
    end.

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
            {error, {invalid_setting, suite, Value,
                     "chachapoly_blake2b | aesgcm_sha512 | aesgcm_sha256 | aesgcm_blake2b"}}
    end.

parse_suites(Value) when is_list(Value), Value =/= [], is_atom(hd(Value)) ->
    case lists:all(fun(S) -> suite_atom(S) =/= error end, Value) of
        true ->
            {ok, Value};
        false ->
            invalid_suites(Value)
    end;
parse_suites(Value) when is_list(Value); is_binary(Value) ->
    Names = [string:trim(Name) || Name <- string:split(to_list(Value), ",", all)],
    case Names =/= [] andalso lists:all(fun(Name) -> Name =/= "" end, Names) of
        true ->
            case [Suite || Name <- Names, {ok, Suite} <- [suite_atom(Name)]] of
                Suites when length(Suites) =:= length(Names) ->
                    {ok, Suites};
                _ ->
                    invalid_suites(Value)
            end;
        false -> invalid_suites(Value)
    end;
parse_suites(Value) ->
    invalid_suites(Value).

suite_atom(chachapoly_blake2b) -> {ok, chachapoly_blake2b};
suite_atom(aesgcm_sha512) -> {ok, aesgcm_sha512};
suite_atom(aesgcm_sha256) -> {ok, aesgcm_sha256};
suite_atom(aesgcm_blake2b) -> {ok, aesgcm_blake2b};
suite_atom("chachapoly_blake2b") -> {ok, chachapoly_blake2b};
suite_atom("aesgcm_sha512") -> {ok, aesgcm_sha512};
suite_atom("aesgcm_sha256") -> {ok, aesgcm_sha256};
suite_atom("aesgcm_blake2b") -> {ok, aesgcm_blake2b};
suite_atom(<<"chachapoly_blake2b">>) -> {ok, chachapoly_blake2b};
suite_atom(<<"aesgcm_sha512">>) -> {ok, aesgcm_sha512};
suite_atom(<<"aesgcm_sha256">>) -> {ok, aesgcm_sha256};
suite_atom(<<"aesgcm_blake2b">>) -> {ok, aesgcm_blake2b};
suite_atom(_) -> error.

invalid_suites(Value) ->
    {error, {invalid_setting, accept_suites, Value,
             "comma-separated suite names from chachapoly_blake2b, aesgcm_sha512, aesgcm_sha256, aesgcm_blake2b"}}.

to_list(Value) when is_binary(Value) ->
    unicode:characters_to_list(Value);
to_list(Value) when is_list(Value) ->
    Value.

%%
%% Config file (-noisegate_optfile)
%%

%% Locates the config file: the `optfile` option, a `-noisegate optfile Path`
%% flag, a `-noisegate_optfile Path` flag, or `NOISEGATE_OPTFILE`, in that
%% order.
optfile_settings(Opts, Flags, Env) ->
    case optfile_path(Opts, Flags, Env) of
        undefined ->
            {ok, #{}};
        Path ->
            read_optfile(Path)
    end.

optfile_path(Opts, Flags, Env) ->
    %% Only the explicit option and the `-noisegate optfile Path` flag are
    %% resolved here: they rank above `-noisegate_optfile`, which
    %% `init_optfile_path/1` consults *before* the `NOISEGATE_OPTFILE`
    %% environment variable. Passing an empty environment keeps the env layer
    %% out of this lookup, so the init argument cannot be shadowed by it.
    case effective("optfile", Opts, Flags, #{}, undefined) of
        undefined ->
            init_optfile_path(Env);
        Path ->
            Path
    end.

init_optfile_path(Env) ->
    case init:get_argument(noisegate_optfile) of
        {ok, Groups} ->
            case [P || G <- Groups, P <- G] of
                [] -> env_optfile(Env);
                [Path | _] -> Path
            end;
        error ->
            env_optfile(Env)
    end.

env_optfile(Env) ->
    case maps:find("optfile", Env) of
        {ok, Path} -> Path;
        error -> undefined
    end.

%% Reads a config file in the spirit of `-ssl_dist_optfile`: Erlang term
%% syntax, one `{Key, Value}` tuple per setting, for example `{suite,
%% aesgcm_blake2b}.` or `{authorized_keys, [{"a@h", "base64key"}]}.`. Values
%% accept the native terms and the string forms used by flags and env.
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
    case expand_env(Path) of
        {ok, Resolved} ->
            file_value(Resolved);
        missing ->
            {error, {file_error, Path}};
        {error, _} = Error ->
            Error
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
