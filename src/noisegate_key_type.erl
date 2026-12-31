%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Key type tokens, key file format and authorized-key naming.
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

-module(noisegate_key_type).

%% Single source of the key type tokens used in Noise protocol names, key file
%% headers and authorized-key file name prefixes, of the versioned key file
%% format, and of the `<token>_<Name>.pub' authorized-key naming. Key
%% generation, key loading and authorization all go through this module; the
%% token strings are not duplicated anywhere else.
%%
%% The key types are classic DH (`dh448', `dhp384') and hybrid DH+KEM
%% (`{hybrid, dh448, mlkem1024}', `{hybrid, dhp384, mlkem1024}'). The hybrid
%% types need OTP 28.1+ with OpenSSL 3.5+ for ML-KEM; detect with
%% `herrie_kem:supported()'.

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
    crypto_curve/1,
    valid_pubkey/2,
    is_hybrid/1,

    authorized_file_name/2,
    parse_authorized_file_name/1,
    prefix_separator/0
]).

-export_type([key_type/0]).

-type key_type() :: dh448 | dhp384 | {hybrid, dh448, mlkem1024} | {hybrid, dhp384, mlkem1024}.

-define(SEPARATOR, "_").

%% The default key type for key generation; the type of the default suite
%% (`aesgcm_sha512_448').
-define(DEFAULT_KEY_TYPE, dh448).

%% The key type new keys get when no `key_type' or `suite' is configured.
-spec default() -> key_type().
default() ->
    ?DEFAULT_KEY_TYPE.

-spec all() -> [key_type()].
all() ->
    [dh448, dhp384, {hybrid, dh448, mlkem1024}, {hybrid, dhp384, mlkem1024}].

%% The token used in the Noise protocol name, in the key file header and as
%% the prefix of authorized-key file names.
-spec token(key_type()) -> string().
token(dh448) -> "448";
token(dhp384) -> "P384";
token({hybrid, dh448, mlkem1024}) -> "448+MLKEM1024";
token({hybrid, dhp384, mlkem1024}) -> "P384+MLKEM1024".

-spec from_token(string()) -> {ok, key_type()} | error.
from_token("448") -> {ok, dh448};
from_token("P384") -> {ok, dhp384};
from_token("448+MLKEM1024") -> {ok, {hybrid, dh448, mlkem1024}};
from_token("P384+MLKEM1024") -> {ok, {hybrid, dhp384, mlkem1024}};
from_token(_) -> error.

-spec supported(key_type()) -> boolean().
supported(KeyType) ->
    lists:member(KeyType, all()).

%% Whether this key type uses a KEM component.
-spec is_hybrid(key_type()) -> boolean().
is_hybrid({hybrid, _, _}) -> true;
is_hybrid(_) -> false.

%% Key sizes and curve parameters are delegated to `herrie_crypto', which maps
%% every DH curve onto the OTP `crypto' implementation.

-spec dhlen(key_type()) -> pos_integer().
dhlen({hybrid, DH, _KEM}) -> herrie_crypto:dhlen(DH);
dhlen(Curve) ->
    herrie_crypto:dhlen(Curve).

%% Length of the DH public key part on the wire and in key files.
-spec dhpklen(key_type()) -> pos_integer().
dhpklen({hybrid, DH, _KEM}) -> herrie_crypto:dhpklen(DH);
dhpklen(Curve) ->
    herrie_crypto:dhpklen(Curve).

%% Total public key length: DH public key plus KEM public key for hybrid types.
-spec pubkey_len(key_type()) -> pos_integer().
pubkey_len({hybrid, DH, KEM}) ->
    herrie_crypto:dhpklen(DH) + herrie_kem:public_key_len(KEM);
pubkey_len(Curve) ->
    dhpklen(Curve).

%% Total secret key length: DH secret plus KEM secret for hybrid types.
-spec seckey_len(key_type()) -> pos_integer().
seckey_len({hybrid, DH, KEM}) ->
    herrie_crypto:dhlen(DH) + herrie_kem:secret_len(KEM);
seckey_len(Curve) ->
    dhlen(Curve).

-spec crypto_curve(key_type()) -> crypto:ec_named_curve().
crypto_curve({hybrid, DH, _KEM}) ->
    herrie_crypto:ecdh_curve(DH);
crypto_curve(Curve) ->
    herrie_crypto:ecdh_curve(Curve).

%% Public keys of the P curve are uncompressed points: exactly `dhpklen'
%% bytes, starting with `0x04'. Secret keys are `dhlen' bytes.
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
    end;
valid_pubkey(Curve, Pub) when is_binary(Pub) ->
    case byte_size(Pub) =:= dhpklen(Curve) of
        false ->
            false;
        true ->
            valid_dh_pubkey(Curve, Pub)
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

%% `<token>_<Name>.pub', for example `P384_alice.pub' or
%% `448+MLKEM1024_my_node_1.pub'. The prefix comes from the key type, never
%% from user input.
-spec authorized_file_name(key_type(), binary() | string()) -> string().
authorized_file_name(Curve, Name) ->
    token(Curve) ++ ?SEPARATOR ++ to_list(Name) ++ ".pub".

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
                {ok, Curve} ->
                    {ok, Curve, unicode:characters_to_binary(Rest)};
                error ->
                    {error, unknown_key_type}
            end;
        _ ->
            {error, missing_prefix}
    end.

to_list(B) when is_binary(B) -> binary_to_list(B);
to_list(L) when is_list(L) -> L.
