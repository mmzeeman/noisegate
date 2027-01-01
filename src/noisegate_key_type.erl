%% @author MM Zeeman <mm@z33m4n.nl>
%% @copyright 2026 MM Zeeman
%% @doc Key type tokens, key file format and authorized-key naming.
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

-module(noisegate_key_type).

%% Single source of the key type tokens used in Noise protocol names, key file
%% headers and authorized-key file name prefixes, of the versioned key file
%% format, and of the `<token>_<Name>.pub' authorized-key naming. Key
%% generation, key loading and authorization all go through this module; the
%% token strings are not duplicated anywhere else.
%%
%% All key types are hybrid DH+KEM. They need OTP 28.1+ with OpenSSL 3.5+
%% for ML-KEM; detect with `herrie_kem:supported()'.

-export([
    all/0,
    default/0,
    token/1,
    from_token/1,
    supported/1,
    dhlen/1,
    dhpklen/1,
    pubkey_len/1,
    seckey_len/1,
    valid_pubkey/2,

    authorized_file_name/2,
    parse_authorized_file_name/1,
    prefix_separator/0
]).

-export_type([key_type/0]).

-type key_type() :: {hybrid, dh25519, mlkem768}
                  | {hybrid, dh448, mlkem1024}
                  | {hybrid, dhp384, mlkem1024}.

-define(SEPARATOR, "_").

%% The default key type for key generation; the type of the default suite
%% (`aesgcm_sha256_25519_mlkem768').
-define(DEFAULT_KEY_TYPE, {hybrid, dh25519, mlkem768}).

%% The default key type for key generation; the type of the default suite.
-spec default() -> key_type().
default() ->
    ?DEFAULT_KEY_TYPE.

-spec all() -> [key_type()].
all() ->
    [{hybrid, dh25519, mlkem768},
     {hybrid, dh448, mlkem1024},
     {hybrid, dhp384, mlkem1024}].

%% The token used in the Noise protocol name, in the key file header and as
%% the prefix of authorized-key file names.
-spec token(key_type()) -> string().
token({hybrid, dh25519, mlkem768}) -> "25519+MLKEM768";
token({hybrid, dh448, mlkem1024}) -> "448+MLKEM1024";
token({hybrid, dhp384, mlkem1024}) -> "P384+MLKEM1024".

-spec from_token(string()) -> {ok, key_type()} | error.
from_token("25519+MLKEM768") -> {ok, {hybrid, dh25519, mlkem768}};
from_token("448+MLKEM1024") -> {ok, {hybrid, dh448, mlkem1024}};
from_token("P384+MLKEM1024") -> {ok, {hybrid, dhp384, mlkem1024}};
from_token(_) -> error.

-spec supported(key_type()) -> boolean().
supported(KeyType) ->
    lists:member(KeyType, all()).

%% Key sizes and curve parameters are delegated to `herrie_crypto', which maps
%% every DH curve onto the OTP `crypto' implementation, and `herrie_kem' for
%% the KEM component.

-spec dhlen(key_type()) -> pos_integer().
dhlen({hybrid, DH, _KEM}) ->
    herrie_crypto:dhlen(DH).

%% Length of the DH public key part on the wire and in key files.
-spec dhpklen(key_type()) -> pos_integer().
dhpklen({hybrid, DH, _KEM}) ->
    herrie_crypto:dhpklen(DH).

%% Total public key length: DH public key plus KEM public key.
-spec pubkey_len(key_type()) -> pos_integer().
pubkey_len({hybrid, DH, KEM}) ->
    herrie_crypto:dhpklen(DH) + herrie_kem:public_key_len(KEM).

%% Total secret key length: DH secret plus KEM secret.
-spec seckey_len(key_type()) -> pos_integer().
seckey_len({hybrid, DH, KEM}) ->
    herrie_crypto:dhlen(DH) + herrie_kem:secret_len(KEM).

%% Public keys are the DH public key followed by the KEM public key. The DH
%% part of P-384 keys is an uncompressed point: exactly `dhpklen' bytes,
%% starting with `0x04'. Secret keys are `dhlen' bytes of DH plus the KEM
%% secret.
-spec valid_pubkey(key_type(), binary()) -> boolean().
valid_pubkey({hybrid, DH, KEM}, Pub) ->
    Dhlen = herrie_crypto:dhpklen(DH),
    Kemlen = herrie_kem:public_key_len(KEM),
    case byte_size(Pub) =:= Dhlen + Kemlen of
        false ->
            false;
        true ->
            <<DHPub:Dhlen/binary, _KEMPub:Kemlen/binary>> = Pub,
            valid_dh_pubkey(DH, DHPub)
    end.

valid_dh_pubkey(dhp384, Pub) ->
    binary:first(Pub) =:= 4;
valid_dh_pubkey(_, _Pub) ->
    true.

%%
%% Authorized-key file names
%%

%% The separator between the key type prefix and the key's own name.
-spec prefix_separator() -> string().
prefix_separator() ->
    ?SEPARATOR.

%% `<token>_<Name>.pub', for example `25519+MLKEM768_alice.pub' or
%% `448+MLKEM1024_my_node_1.pub'. The prefix comes from the key type, never
%% from user input.
-spec authorized_file_name(key_type(), binary() | string()) -> string().
authorized_file_name(KeyType, Name) ->
    token(KeyType) ++ ?SEPARATOR ++ to_list(Name) ++ ".pub".

%% Parses an authorized-key file name (the base name, with or without the
%% `.pub' extension). Returns the key type of the prefix and the key's own
%% name. The prefix must be a key type token followed by the separator;
%% anything else is rejected.
-spec parse_authorized_file_name(string() | binary()) ->
          {ok, key_type(), binary()} |
          {error, missing_prefix | unknown_key_type| bad_prefix}.
parse_authorized_file_name(Name0) ->
    Base = filename:basename(to_list(Name0), ".pub"),
    case string:split(Base, ?SEPARATOR, leading) of
        [Prefix, Rest] when Rest =/= "" ->
            case from_token(Prefix) of
                {ok, KeyType} ->
                    {ok, KeyType, unicode:characters_to_binary(Rest)};
                error ->
                    {error, unknown_key_type}
            end;
        _ ->
            {error, missing_prefix}
    end.

to_list(B) when is_binary(B) -> binary_to_list(B);
to_list(L) when is_list(L) -> L.
