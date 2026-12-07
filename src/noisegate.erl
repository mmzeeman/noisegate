%% @author Maas-Maarten Zeeman <mmzeeman@xs4all.nl>
%% @copyright 2026 Maas-Maarten Zeeman
%% @doc Provides an overview of noisegate connections made by the node. 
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

-module(noisegate).

-export([
    connections/0,
    
    is_noisegate_controller/1
]).

connections() ->
    [connection_info(Node, Entity) || {Node, Entity} <- erlang:system_info(dist_ctrl)].

connection_info(Node, Entity) ->
    #{ node => Node, 
       is_noisegate_controller => is_noisegate_controller(Entity)}.

%controller_info(Controller) ->
%    Ref = make_ref(),
%    Controller ! {info, Ref, self()},
%    receive
%        {Ref, Info} -> Info
%    after 1000 ->
%        timeout
%    end.

is_noisegate_controller(Pid) when is_pid(Pid) ->
    case erlang:process_info(Pid, initial_call) of
        {initial_call, {noisegate_dist, _, _}} ->
            true;
        _ ->
            false
    end;
is_noisegate_controller(_Entity) ->
    false.
