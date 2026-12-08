%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Curve tokens, key file format and authorized-key naming.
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

-module(noisegate_curves).

%% Single source of the curve tokens used in Noise protocol names, key file
%% headers and authorized-key file name prefixes, of the versioned key file
%% format, and of the `<Curve>_<Name>.pub' authorized-key naming. Key
%% generation, key loading and authorization all go through this module; the
%% token strings are not duplicated anywhere else.
%%
%% The curves `448', `P384', `P521', `BP384' and `BP512' are not standard Noise
%% DH functions; they are herrie-specific extensions mapped onto OTP `crypto'
%% curves (see `herrie_crypto:ecdh_curve/1').

-export([
    curves/0,
    token/1,
    from_token/1,
    supported/1,
    dhlen/1,
    dhpklen/1,
    crypto_curve/1,
    valid_pubkey/2,

    key_format_version/0,
    key_header/1,
    parse_key_header/1,

    authorized_file_name/2,
    parse_authorized_file_name/1,
    prefix_separator/0
]).

-export_type([curve/0]).

-type curve() :: dh25519 | dh448 | dhp384 | dhp521 | dhbp384 | dhbp512.

-define(FORMAT, "noisegate-key").
-define(SEPARATOR, "_").

%% The curve of the default suite (`aesgcm_sha512'); also the default curve
%% for key generation.
-define(DEFAULT_CURVE, dh25519).

-spec curves() -> [curve()].
curves() ->
    [dh25519, dh448, dhp384, dhp521, dhbp384, dhbp512].

%% The token used in the Noise protocol name (`Noise_XX_<Token>_...'), in the
%% key file header and as the prefix of authorized-key file names.
-spec token(curve()) -> string().
token(dh25519) -> "25519";
token(dh448) -> "448";
token(dhp384) -> "P384";
token(dhp521) -> "P521";
token(dhbp384) -> "BP384";
token(dhbp512) -> "BP512".

-spec from_token(string()) -> {ok, curve()} | error.
from_token("25519") -> {ok, dh25519};
from_token("448") -> {ok, dh448};
from_token("P384") -> {ok, dhp384};
from_token("P521") -> {ok, dhp521};
from_token("BP384") -> {ok, dhbp384};
from_token("BP512") -> {ok, dhbp512};
from_token(_) -> error.

-spec supported(curve()) -> boolean().
supported(Curve) ->
    lists:member(Curve, curves()).

%% The default curve uses fixed Noise-standard values and never calls into
%% herrie, so that `noisegate_guests' and the escript work for 25519 keys
%% without herrie on the code path. The five herrie-specific curves delegate
%% to `herrie_crypto'.

-define(DH25519_DHLEN, 32).
-define(DH25519_DHPKLEN, 32).

-spec dhlen(curve()) -> pos_integer().
dhlen(dh25519) ->
    ?DH25519_DHLEN;
dhlen(Curve) ->
    herrie_crypto:dhlen(Curve).

%% Length of an encoded public key on the wire and in key files. For `25519'
%% and `448' this equals `dhlen/1'; the P and BP curves use uncompressed
%% points.
-spec dhpklen(curve()) -> pos_integer().
dhpklen(dh25519) ->
    ?DH25519_DHPKLEN;
dhpklen(Curve) ->
    herrie_crypto:dhpklen(Curve).

-spec crypto_curve(curve()) -> crypto:ec_named_curve().
crypto_curve(dh25519) ->
    x25519;
crypto_curve(Curve) ->
    herrie_crypto:ecdh_curve(Curve).

%% Public keys of the P and BP curves are uncompressed points: exactly
%% `dhpklen' bytes, starting with `0x04'. Secret keys are `dhlen' bytes.
-spec valid_pubkey(curve(), binary()) -> boolean().

valid_pubkey(Curve, Pub) when is_binary(Pub) ->
    case byte_size(Pub) =:= dhpklen(Curve) of
        false ->
            false;
        true ->
            case point_curve(Curve) of
                true -> binary:first(Pub) =:= 4;
                false -> true
            end
    end.

point_curve(dhbp384) -> true;
point_curve(dhbp512) -> true;
point_curve(dhp384) -> true;
point_curve(dhp521) -> true;
point_curve(_) -> false.

%%
%% Key file format
%%

%% Version of the key file format written by this noisegate.
-spec key_format_version() -> 1.
key_format_version() ->
    1.

%% First line of a key file: `noisegate-key 1 <Curve>'. The second line holds
%% the key, base64 encoded (secret keys) or an authorized line (public keys).
-spec key_header(curve()) -> binary().
key_header(Curve) ->
    iolist_to_binary([?FORMAT, " ", integer_to_binary(key_format_version()),
                      " ", token(Curve)]).

%% Parses the first line of a key file. Returns the curve, or an error that
%% distinguishes an old (pre-header) file from an unknown version or an
%% unknown curve.
-spec parse_key_header(binary()) ->
          {ok, curve()} |
          {error, old_key_format | bad_key_format | {bad_key_version, term()}
                  | {unknown_curve, term()}}.
parse_key_header(Line0) ->
    Line = string:trim(Line0, leading),
    case string:split(Line, <<" ">>) of
        [Format, Rest] when Format =:= <<?FORMAT>> ->
            parse_header_rest(Rest);
        _ ->
            {error, old_key_format}
    end.

parse_header_rest(Rest) ->
    case string:split(string:trim(Rest), <<" ">>) of
        [Version, Token] ->
            case string:to_integer(Version) of
                {1, <<>>} ->
                    case from_token(binary_to_list(Token)) of
                        {ok, Curve} -> {ok, Curve};
                        error -> {error, {unknown_curve, Token}}
                    end;
                _ ->
                    {error, {bad_key_version, Version}}
            end;
        _ ->
            {error, bad_key_format}
    end.

%%
%% Authorized-key file names
%%

%% The separator between the curve prefix and the key's own name.
-spec prefix_separator() -> string().
prefix_separator() ->
    ?SEPARATOR.

%% `<Curve>_<Name>.pub', for example `P384_alice.pub' or `BP512_my_node_1.pub'.
%% The prefix comes from the curve in the key file header, never from user
%% input.
-spec authorized_file_name(curve(), binary() | string()) -> string().
authorized_file_name(Curve, Name) ->
    token(Curve) ++ ?SEPARATOR ++ to_list(Name) ++ ".pub".

%% Parses an authorized-key file name (the base name, with or without the
%% `.pub' extension). Returns the curve of the prefix and the key's own name.
%% The prefix must be a curve token followed by the separator; anything else
%% is rejected.
-spec parse_authorized_file_name(string() | binary()) ->
          {ok, curve(), binary()} |
          {error, missing_prefix | unknown_curve | bad_prefix}.
parse_authorized_file_name(Name0) ->
    Base = filename:basename(to_list(Name0), ".pub"),
    case string:split(Base, ?SEPARATOR, leading) of
        [Prefix, Rest] when Rest =/= "" ->
            case from_token(Prefix) of
                {ok, Curve} ->
                    {ok, Curve, unicode:characters_to_binary(Rest)};
                error ->
                    {error, unknown_curve}
            end;
        _ ->
            {error, missing_prefix}
    end.

to_list(B) when is_binary(B) -> binary_to_list(B);
to_list(L) when is_list(L) -> L.
