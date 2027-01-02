%% @author MM Zeeman <mm@z33m4n.nl>
%% @copyright 2026 MM Zeeman
%% @doc Noisegate dist supervisor started by net_kernel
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

-module(noisegate_dist_sup).
-behaviour(supervisor).

-export([childspecs/0, start_link/0, init/1]).

childspecs() ->
    {ok, [#{id => ?MODULE,
            start => {?MODULE, start_link, []},
            restart => permanent,
            shutdown => infinity,
            type => supervisor,
            modules => [?MODULE]}]}.

start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    _ = noisegate_dist_config:create_config_table(),
    _ = noisegate_replay:create_table(),
    case check_mlkem() of
        ok ->
            case noisegate_dist_config:load_settings() of
                ok ->
                    child_specs();
                {error, Reason} ->
                    exit({invalid_settings, Reason})
            end;
        {error, Reason} ->
            exit({mlkem_unavailable, Reason})
    end.

%% ML-KEM requires OTP 28.1+ with OpenSSL 3.5+. Both mlkem768 and mlkem1024
%% are needed for the hybrid key types.
check_mlkem() ->
    Supported = herrie_kem:supported(),
    Missing = [Kem || Kem <- [mlkem768, mlkem1024],
                      not lists:member(Kem, Supported)],
    case Missing of
        [] -> ok;
        _ -> {error, {missing_kems, Missing, Supported}}
    end.

child_specs() ->
    Config = #{id => noisegate_dist_config,
               start => {noisegate_dist_config, start_link, []},
               restart => permanent,
               shutdown => 5000,
               type => worker,
               modules => [noisegate_dist_config]},
    {ok, {#{strategy => one_for_one, intensity => 10, period => 3600},
          [Config]}}.
