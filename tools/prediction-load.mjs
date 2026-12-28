// Local CPU fixture, not a network or physics capacity estimate.
import assert from 'node:assert/strict'
import {InputTimeline, predictionIslands} from '../sdk/browser/distributed.js'

for (const players of [2, 4, 8, 16, 32, 64]) {
  const timeline = new InputTimeline({players, generation: 1})
  const times = []
  const agents = Array.from({length: players}, (_, id) => ({
    id, x: id * 10, z: 0, vx: 10, vz: 0, radius: 1
  }))
  let previous = []
  for (let tick = 1; tick <= 3600; tick++) {
    const start = performance.now()
    for (let seat = 0; seat < players; seat++) {
      const cmd = {seat, generation: 1, seq: tick, target: tick, payload: seat + tick}
      assert(timeline.push(cmd, tick - 1))
      assert(timeline.push({...cmd}, tick - 1))
    }
    const {inputs, ack} = timeline.consume(tick)
    const spacing = tick % 120 < 60 ? 10 : 2
    for (const agent of agents) {
      agent.x = agent.id * spacing
      assert.equal(ack[agent.id], tick)
      assert.equal(inputs[agent.id], tick + agent.id)
    }
    previous = predictionIslands(agents, {previous})
    assert.equal(previous.length, spacing === 10 ? players : 1)
    times.push(performance.now() - start)
  }
  times.sort((a,b) => a-b)
  console.log({players, ticks: times.length, changes: times.length*players,
    p95us: Math.round(times[Math.ceil(times.length * 0.95)-1] * 1000)})
}
